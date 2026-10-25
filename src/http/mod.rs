//! The HTTP layer: the `/v1` router, the OpenAPI document and the request tracing.
//!
//! Every handler carries a `#[utoipa::path]` annotation and is listed in [`ApiDoc`], so its
//! reference documentation appears in Swagger UI at `/docs` (reference lives in code, BA-01).

mod ops;
mod trace;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use sqlx::PgPool;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::auth::MainApiAuth;
use crate::config::Config;
use crate::error::{ApiError, ErrorBody};

pub use trace::{observe, record_attempt_id};

/// State shared by every handler; later tasks add their services here.
#[derive(Clone)]
pub struct AppState {
    /// The Core DB pool.
    pub db: PgPool,
    /// The validated configuration.
    pub config: Arc<Config>,
}

impl AppState {
    /// The state with the Main API tokens, which [`router`] puts on the Main API sub-router.
    pub fn new(db: PgPool, config: Arc<Config>, main_api: MainApiAuth) -> Self {
        let _ = (db, config, main_api);
        todo!("#33")
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(ops::health, ops::ready),
    components(schemas(ErrorBody)),
    tags(
        (name = "Operations", description = "Health, readiness and metrics for operators")
    ),
    info(
        title = "Rayshomar Core-API",
        version = "0.2.0",
        description = "Election orchestration, ballot verification and homomorphic tally for Rayshomar"
    )
)]
struct ApiDoc;

/// Builds the router with every route under `/v1`, Swagger UI at `/docs`, JSON 404 and 405
/// responses, and the request tracing of [`observe`].
pub fn router(state: AppState) -> Router {
    let router = Router::new()
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .route("/v1/health", get(ops::health))
        .route("/v1/ready", get(ops::ready))
        .fallback(|| async { ApiError::NotFound("route not found".into()) })
        .method_not_allowed_fallback(|| async { ApiError::MethodNotAllowed })
        .with_state(state);
    observe(router)
}
