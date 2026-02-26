use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use sqlx::PgPool;

use crate::crypto::AppResult;
use crate::models::{GetKeysResponse, GetResultResponse, GroupResult, Specification};

#[utoipa::path(
    get,
    path = "/get_keys/{election_id}",
    tag = "Query",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    responses(
        (status = 200, description = "Public key and CRS retrieved successfully", body = GetKeysResponse),
        (status = 404, description = "Election not found", body = String)
    )
)]
pub async fn get_keys(
    Path(election_id): Path<i32>,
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

#[utoipa::path(
    get,
    path = "/get_result/{election_id}",
    tag = "Query",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    responses(
        (status = 200, description = "Election results retrieved successfully", body = GetResultResponse),
        (status = 404, description = "Election not found or results not available", body = String)
    )
)]
pub async fn get_result(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
) -> AppResult<Json<GetResultResponse>> {
    let record = sqlx::query!(
        r#"
            SELECT results, specification FROM election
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

    let all_results: Vec<u8> = serde_json::from_value(results_json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to parse results: {}", e),
        )
    })?;

    // Parse specifications to group results
    let specification_value = record.specification.ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "Election specification not found".to_string(),
    ))?;

    let specifications: Vec<Specification> =
        serde_json::from_value(specification_value).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to parse specifications: {}", e),
            )
        })?;

    // Split results based on specifications
    let mut groups: Vec<GroupResult> = Vec::new();
    let mut offset = 0;

    for spec in specifications.iter() {
        let can_count = spec.can_count as usize;

        // Check if we have enough results for this specification
        if offset + can_count > all_results.len() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Result count mismatch: specification requires {} values, but only {} available from position {}",
                    can_count,
                    all_results.len() - offset,
                    offset
                ),
            ));
        }

        // Extract results for this group
        let group_results = all_results[offset..offset + can_count].to_vec();

        groups.push(GroupResult {
            can_group_no: spec.can_group_no,
            results: group_results,
        });

        offset += can_count;
    }

    // Verify all results have been accounted for
    if offset != all_results.len() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "Result count mismatch: expected {} values based on specifications, but got {}",
                offset,
                all_results.len()
            ),
        ));
    }

    Ok(Json(GetResultResponse { groups }))
}
