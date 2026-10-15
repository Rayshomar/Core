//! HTTP routes and the OpenAPI document.
//!
//! Every handler carries a `#[utoipa::path]` annotation and is listed in
//! [`ApiDoc`], so its reference documentation appears in Swagger UI at
//! `/docs` (reference lives in code, BA-01).

use axum::{Router, http::StatusCode, routing};
use sqlx::PgPool;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

#[derive(OpenApi)]
#[openapi(
    paths(health),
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

/// Builds the router with every route, Swagger UI and the shared state.
pub fn create_router(dbpool: PgPool) -> Router {
    Router::new()
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .route("/health", routing::get(health))
        .with_state(dbpool)
        .fallback(fallback)
}

/// Liveness check: answers as long as the process serves HTTP.
///
/// Placeholder for the Operations group (`src/Design.md` §4); readiness and
/// metrics come later.
#[utoipa::path(
    get,
    path = "/health",
    tag = "Operations",
    responses(
        (status = 200, description = "The service is running", body = String)
    )
)]
async fn health() -> &'static str {
    "ok"
}

async fn fallback() -> (StatusCode, &'static str) {
    (StatusCode::NOT_FOUND, "route doesn't exist")
}
