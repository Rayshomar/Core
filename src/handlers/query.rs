use axum::{extract::State, http::StatusCode, Json};
use sqlx::PgPool;

use crate::crypto::{deserialize_data, generate_crs, generate_keys, generate_tfhe_config, serialize_data, AppResult};
use crate::models::{GetKeysResponse, GetResultResponse};

pub async fn get_keys(
    axum::extract::Path(election_id): axum::extract::Path<i32>,
    State(dbpool): State<PgPool>,
) -> AppResult<Json<GetKeysResponse>> {
    let record = sqlx::query!(
        r#"
            SELECT public_key, crs FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    Ok(Json(GetKeysResponse {
        public_key: record.public_key,
        crs: record.crs,
    }))
}

pub async fn get_result(
    axum::extract::Path(election_id): axum::extract::Path<i32>,
    State(dbpool): State<PgPool>,
) -> AppResult<Json<GetResultResponse>> {
    let record = sqlx::query!(
        r#"
            SELECT results FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    let results_json = record.results.ok_or((
        StatusCode::BAD_REQUEST,
        "Results not available yet".to_string(),
    ))?;

    let results: Vec<u8> = serde_json::from_value(results_json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to parse results: {}", e),
        )
    })?;

    Ok(Json(GetResultResponse { results }))
}
