use axum::{http::StatusCode, routing, Router};
use sqlx::PgPool;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::handlers::{
    calc_sum, decrypt_sum, get_keys, get_result, init_key_gen, test_vote, verify_vote,
};
use crate::models::{
    GetKeysResponse, GetResultResponse, InitPayload, TestVotePayload, VerifyVotePayload,
};

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::election::init_key_gen,
        crate::handlers::query::get_keys,
        crate::handlers::vote::verify_vote,
        crate::handlers::vote::test_vote,
        crate::handlers::computation::calc_sum,
        crate::handlers::computation::decrypt_sum,
        crate::handlers::query::get_result,
    ),
    components(
        schemas(InitPayload, crate::models::Specification, GetKeysResponse, 
                VerifyVotePayload, TestVotePayload, GetResultResponse, 
                crate::models::GroupResult)
    ),
    tags(
        (name = "Election", description = "Election management endpoints"),
        (name = "Vote", description = "Vote submission endpoints"),
        (name = "Computation", description = "Homomorphic computation endpoints"),
        (name = "Query", description = "Query endpoints for keys and results")
    ),
    info(
        title = "Rayshomar Crypto API",
        version = "0.1.0",
        description = "API for homomorphic encryption voting system using TFHE"
    )
)]
struct ApiDoc;

pub fn create_router(dbpool: PgPool) -> Router {
    Router::new()
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .route("/", routing::get(|| async { "Ayooo" }))
        .route("/init_key_gen/{election_id}", routing::post(init_key_gen))
        .route("/get_keys/{election_id}", routing::get(get_keys))
        .route("/verify_vote/{election_id}", routing::post(verify_vote))
        .route("/test_vote/{election_id}", routing::post(test_vote))
        .route("/calc_sum/{election_id}", routing::post(calc_sum))
        .route("/decrypt_sum/{election_id}", routing::post(decrypt_sum))
        .route("/get_result/{election_id}", routing::get(get_result))
        .with_state(dbpool)
        .fallback(fallback)
}

async fn fallback() -> (StatusCode, &'static str) {
    (StatusCode::NOT_FOUND, "route doesn't exist")
}
