use axum::{Router, http::StatusCode, routing};
use sqlx::PgPool;

use crate::handlers::{
    calc_sum, decrypt_sum, get_keys, get_result, init_key_gen, test_vote, verify_vote,
};

pub fn create_router(dbpool: PgPool) -> Router {
    Router::new()
        .route("/", axum::routing::get(|| async { "Ayooo" }))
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
