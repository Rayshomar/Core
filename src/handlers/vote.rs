use axum::{extract::State, http::StatusCode, Json};
use sqlx::PgPool;
use tfhe::ProvenCompactCiphertextList;

use crate::crypto::{deserialize_data, AppResult, ENCRYPTION_METADATA};
use crate::models::VerifyVotePayload;

pub async fn verify_vote(
    axum::extract::Path(election_id): axum::extract::Path<i32>,
    State(dbpool): State<PgPool>,
    Json(payload): Json<VerifyVotePayload>,
) -> AppResult<StatusCode> {
    // Fetch election data
    let election = sqlx::query!(
        r#"
            SELECT id, public_key, crs FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    // Deserialize keys
    let public_key = deserialize_data(&election.public_key, "public key")?;
    let crs = deserialize_data(&election.crs, "CRS")?;

    // Deserialize the proven ciphertext list
    let proven_list: ProvenCompactCiphertextList =
        bincode::deserialize(&payload.encrypted_vote).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Failed to deserialize vote: {}", e),
            )
        })?;

    // Verify the proof
    let _expander = proven_list
        .verify_and_expand(&crs, &public_key, ENCRYPTION_METADATA)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Vote verification failed: {}", e),
            )
        })?;

    // Save the vote to database
    sqlx::query!(
        r#"
            INSERT INTO vote (election_id, external_voter_id, encrypted_vote, share_count)
            VALUES ($1, $2, $3, $4)
        "#,
        election.id,
        payload.external_voter_id,
        payload.encrypted_vote,
        payload.share_count
    )
    .execute(&dbpool)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save vote: {}", e),
        )
    })?;

    Ok(StatusCode::CREATED)
}
