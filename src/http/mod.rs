//! The HTTP layer: the `/v1` router, the OpenAPI document and the request tracing.
//!
//! Every handler carries a `#[utoipa::path]` annotation and is listed in [`ApiDoc`], so its
//! reference documentation appears in Swagger UI at `/docs` (reference lives in code, BA-01).

mod agent;
mod ballots;
mod board;
mod elections;
mod lifecycle;
mod ops;
mod participants;
mod registration;
mod trace;
mod wasm;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use sqlx::PgPool;
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_swagger_ui::SwaggerUi;

use crate::auth::MainApiAuth;
use crate::config::Config;
use crate::error::{ApiError, ErrorBody};
use crate::secrets::Secrets;

pub use trace::{RequestId, observe, record_attempt_id};

/// State shared by every handler; later tasks add their services here.
#[derive(Clone)]
pub struct AppState {
    /// The Core DB pool.
    pub db: PgPool,
    /// The validated configuration.
    pub config: Arc<Config>,
    /// The Main API tokens.
    pub main_api: MainApiAuth,
    /// The configured secrets, once loaded ([`AppState::with_secrets`]); `/v1/ready` checks each.
    pub secrets: Option<Secrets>,
    wasm: Option<Arc<crate::wasm::Registry>>,
    pub(crate) lifecycle: Option<crate::elections::transitions::Lifecycle>,
}

impl AppState {
    /// The state with the Main API tokens, which [`router`] puts on the Main API sub-router.
    pub fn new(db: PgPool, config: Arc<Config>, main_api: MainApiAuth) -> Self {
        Self {
            db,
            config,
            main_api,
            secrets: None,
            lifecycle: None,
            wasm: None,
        }
    }

    /// The state with the secrets loaded at start-up.
    pub fn with_secrets(self, secrets: Secrets) -> Self {
        Self {
            secrets: Some(secrets),
            ..self
        }
    }

    /// Serve the same verified release used at Starting.
    pub fn with_wasm(mut self, registry: Arc<crate::wasm::Registry>) -> Self {
        self.wasm = Some(registry);
        self
    }

    /// Shares the scheduler's lifecycle and selected DKG backend with HTTP handlers.
    pub fn with_lifecycle(self, lifecycle: crate::elections::transitions::Lifecycle) -> Self {
        Self {
            lifecycle: Some(lifecycle),
            ..self
        }
    }
}

/// Declares the `bearer` security scheme that Main API endpoints name in `security(...)`.
struct BearerScheme;

impl Modify for BearerScheme {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "bearer",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        wasm::manifest,
        wasm::artifact,
        ops::health,
        ops::ready,
        board::log,
        agent::params,
        agent::submit,
        agent::attest,
        ballots::inputs,
        ballots::submit,
        ballots::status,
        elections::create_organization,
        elections::create_election,
        elections::get_election,
        elections::edit_election,
        participants::add,
        participants::remove,
        participants::list,
        registration::issue_token,
        registration::register,
        registration::progress,
        registration::token_context,
        registration::register_with_token,
        lifecycle::start,
        lifecycle::stop,
        lifecycle::cancel,
        lifecycle::eligibility_proof,
        lifecycle::leaf_list
    ),
    components(schemas(ErrorBody)),
    modifiers(&BearerScheme),
    tags(
        (name = "Operations", description = "Health, readiness and metrics for operators"),
        (name = "Elections", description = "Organizations and elections: create, read, and edit while the current attempt is in Ready"),
        (name = "Life cycle", description = "Start, stop and cancel the current attempt"),
        (name = "Voting support", description = "Ballot submission and status by leaf"),
        (name = "Participants", description = "Voters and authorities by external ID, while the current attempt is in Ready"),
        (name = "Key holders", description = "Signed no-chain authority contributions"),
        (name = "Election data", description = "Cached on-chain data and, in no-chain mode, the board log")
    ),
    info(
        title = "Rayshomar Core-API",
        version = "0.2.0",
        description = "Election orchestration, ballot verification and homomorphic tally for Rayshomar"
    )
)]
struct ApiDoc;

/// Builds the router with every route under `/v1`, Swagger UI at `/docs`, JSON 404 and 405
/// responses, and the request tracing of [`observe`]. The Main API routes sit on a sub-router
/// behind the Bearer check; the operations routes and `/docs` stay open (§4), and the token
/// registration routes check the registration token in their body instead (BA-08).
pub fn router(state: AppState) -> Router {
    // Later tasks add the Main API endpoints here.
    let main_api = state.main_api.protect(
        Router::<AppState>::new()
            .route("/v1/wasm/manifest", get(wasm::manifest))
            .route("/v1/wasm/{module}/{version}/{*file}", get(wasm::artifact))
            .route("/v1/organizations", post(elections::create_organization))
            .route("/v1/elections", post(elections::create_election))
            .route(
                "/v1/elections/{election_id}",
                get(elections::get_election).patch(elections::edit_election),
            )
            .route(
                "/v1/elections/{election_id}/participants",
                get(participants::list).post(participants::add),
            )
            .route(
                "/v1/elections/{election_id}/participants/remove",
                post(participants::remove),
            )
            .route(
                "/v1/elections/{election_id}/registration-tokens",
                post(registration::issue_token),
            )
            .route(
                "/v1/elections/{election_id}/registrations",
                post(registration::register),
            )
            .route(
                "/v1/elections/{election_id}/registration-progress",
                get(registration::progress),
            )
            .route("/v1/elections/{election_id}/start", post(lifecycle::start))
            .route("/v1/elections/{election_id}/stop", post(lifecycle::stop))
            .route(
                "/v1/elections/{election_id}/cancel",
                post(lifecycle::cancel),
            )
            .route(
                "/v1/elections/{election_id}/eligibility-proof",
                post(lifecycle::eligibility_proof),
            )
            .route("/v1/attempts/{attempt_id}/board", get(board::log))
            .route(
                "/v1/attempts/{attempt_id}/ballot-params",
                get(agent::params),
            )
            .route(
                "/v1/attempts/{attempt_id}/attestations",
                post(agent::attest).layer(DefaultBodyLimit::max(2048)),
            )
            .route(
                "/v1/attempts/{attempt_id}/authority",
                post(agent::submit).layer(DefaultBodyLimit::max(16 * 1024)),
            )
            .route(
                "/v1/attempts/{attempt_id}/ballot-inputs",
                get(ballots::inputs),
            )
            .route(
                "/v1/attempts/{attempt_id}/leaf-list",
                get(lifecycle::leaf_list),
            ),
    );
    let router = Router::new()
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .route("/v1/health", get(ops::health))
        .route("/v1/ready", get(ops::ready))
        .route(
            "/v1/registration/context",
            post(registration::token_context),
        )
        .route("/v1/registration", post(registration::register_with_token))
        .route(
            "/v1/attempts/{attempt_id}/ballots",
            post(ballots::submit).layer(DefaultBodyLimit::max(ballots::MAX_BODY)),
        )
        .route(
            "/v1/attempts/{attempt_id}/ballots/{leaf}",
            get(ballots::status),
        )
        .merge(main_api)
        .fallback(|| async { ApiError::NotFound("route not found".into()) })
        .method_not_allowed_fallback(|| async { ApiError::MethodNotAllowed })
        .with_state(state);
    observe(router)
}
