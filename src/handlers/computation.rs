use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use sqlx::PgPool;
use tfhe::{FheUint8, ProvenCompactCiphertextList, ServerKey, prelude::*, set_server_key};

use crate::crypto::{AppResult, ENCRYPTION_METADATA, deserialize_data, serialize_data};

#[utoipa::path(
    post,
    path = "/calc_sum/{election_id}",
    tag = "Computation",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    responses(
        (status = 200, description = "Sum calculated successfully"),
        (status = 404, description = "Election not found", body = String),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn calc_sum(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
) -> AppResult<StatusCode> {
    // Fetch election data
    let election = sqlx::query!(
        r#"
            SELECT id, public_key, crs,secret_key FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    // Deserialize keys
    let public_key: tfhe::CompactPublicKey = deserialize_data(&election.public_key, "public key")?;
    let secret_key: tfhe::ClientKey = deserialize_data(&election.secret_key, "secret key")?;
    let server_key = ServerKey::new(&secret_key);
    let crs = deserialize_data(&election.crs, "CRS")?;

    // Set server key for FHE operations
    set_server_key(server_key);

    // Fetch all votes for this election
    let votes = sqlx::query!(
        r#"
            SELECT encrypted_vote FROM vote
            WHERE election_id = $1
        "#,
        election.id
    )
    .fetch_all(&dbpool)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to fetch votes: {}", e),
        )
    })?;

    if votes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "No votes to sum".to_string()));
    }

    // Determine the vector size from the first vote
    let first_proven: ProvenCompactCiphertextList = bincode::deserialize(&votes[0].encrypted_vote)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to deserialize first vote: {}", e),
            )
        })?;

    let first_expander = first_proven
        .verify_and_expand(&crs, &public_key, ENCRYPTION_METADATA)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to verify first vote: {}", e),
            )
        })?;

    // Count elements in first vote to determine vector size
    let mut vector_size = 0;
    while let Ok(Some(_)) = first_expander.get::<FheUint8>(vector_size) {
        vector_size += 1;
    }

    // Initialize sum vector
    let mut sum_vector: Vec<Option<FheUint8>> = vec![None; vector_size];

    // Process all votes
    for vote_record in &votes {
        let proven_list: ProvenCompactCiphertextList =
            bincode::deserialize(&vote_record.encrypted_vote).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to deserialize vote: {}", e),
                )
            })?;

        let expander = proven_list
            .verify_and_expand(&crs, &public_key, ENCRYPTION_METADATA)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to verify vote: {}", e),
                )
            })?;

        // Add each element to sum vector
        for j in 0..vector_size {
            let value: FheUint8 = expander
                .get(j)
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to extract vote element: {}", e),
                    )
                })?
                .ok_or((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Vote element not found".to_string(),
                ))?;

            sum_vector[j] = match &sum_vector[j] {
                None => Some(value),
                Some(sum) => Some(sum + &value),
            };
        }
    }

    // Serialize the sum vector
    let cipher_sum_bin = serialize_data(&sum_vector, "cipher sum")?;

    // Save cipher_sum to database
    sqlx::query!(
        r#"
            UPDATE election SET cipher_sum = $1, updated_at = NOW()
            WHERE id = $2
        "#,
        cipher_sum_bin,
        election.id
    )
    .execute(&dbpool)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save cipher sum: {}", e),
        )
    })?;

    Ok(StatusCode::OK)
}

#[utoipa::path(
    post,
    path = "/decrypt_sum/{election_id}",
    tag = "Computation",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    responses(
        (status = 200, description = "Sum decrypted successfully"),
        (status = 404, description = "Election not found or sum not calculated", body = String),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn decrypt_sum(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
) -> AppResult<StatusCode> {
    // Fetch election data
    let election = sqlx::query!(
        r#"
            SELECT id, secret_key, cipher_sum FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    // Check if cipher_sum exists
    let cipher_sum_bin = election.cipher_sum.ok_or((
        StatusCode::BAD_REQUEST,
        "Cipher sum not calculated yet".to_string(),
    ))?;

    // Deserialize client key
    let client_key = deserialize_data(&election.secret_key, "client key")?;

    // Deserialize cipher sum
    let sum_vector: Vec<Option<FheUint8>> = bincode::deserialize(&cipher_sum_bin).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to deserialize cipher sum: {}", e),
        )
    })?;

    // Decrypt the sum vector
    let decrypted_results: Vec<u8> = sum_vector
        .iter()
        .map(|opt_val| {
            opt_val
                .as_ref()
                .ok_or("Missing sum element")
                .map(|val| val.decrypt(&client_key))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Decryption failed: {}", e),
            )
        })?;

    // Save results to database
    let results_json = serde_json::to_value(&decrypted_results).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to serialize results: {}", e),
        )
    })?;

    sqlx::query!(
        r#"
            UPDATE election SET results = $1, updated_at = NOW()
            WHERE id = $2
        "#,
        results_json,
        election.id
    )
    .execute(&dbpool)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save results: {}", e),
        )
    })?;

    Ok(StatusCode::OK)
}
