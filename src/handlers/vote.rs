use axum::{
    extract::{Json, Path, State},
    http::StatusCode,
};
use sqlx::PgPool;
use tfhe::{ProvenCompactCiphertextList, zk::ZkComputeLoad};

use crate::crypto::{AppResult, ENCRYPTION_METADATA, deserialize_data, serialize_data};
use crate::models::{TestVotePayload, VerifyVotePayload};

pub async fn verify_vote(
    Path(election_id): Path<i32>,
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
    let proven_list: ProvenCompactCiphertextList = bincode::deserialize(&payload.encrypted_vote)
        .map_err(|e| {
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

pub async fn test_vote(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
    Json(payload): Json<TestVotePayload>,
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

    // Create compact ciphertext list with proof from raw vote values
    let mut builder = ProvenCompactCiphertextList::builder(&public_key);
    for &vote in &payload.votes {
        builder.push(vote);
    }

    let compact_list = builder
        .build_with_proof_packed(&crs, ENCRYPTION_METADATA, ZkComputeLoad::Proof)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to create compact ciphertext list: {}", e),
            )
        })?;

    // Serialize the compact ciphertext list
    let encrypted_vote = serialize_data(&compact_list, "encrypted vote")?;

    // Save the vote to database
    sqlx::query!(
        r#"
            INSERT INTO vote (election_id, external_voter_id, encrypted_vote, share_count)
            VALUES ($1, $2, $3, $4)
        "#,
        election.id,
        payload.external_voter_id,
        encrypted_vote,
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
