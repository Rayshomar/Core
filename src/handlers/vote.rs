use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use sqlx::PgPool;
use tfhe::{FheUint8, ProvenCompactCiphertextList, prelude::*, set_server_key, zk::ZkComputeLoad};

use crate::crypto::{AppResult, ENCRYPTION_METADATA, deserialize_data, serialize_data};
use crate::models::{Specification, TestVotePayload, VerifyVotePayload};

#[utoipa::path(
    post,
    path = "/verify_vote/{election_id}",
    tag = "Vote",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    request_body = VerifyVotePayload,
    responses(
        (status = 201, description = "Vote verified and stored successfully"),
        (status = 400, description = "Invalid vote or verification failed", body = String),
        (status = 404, description = "Election not found", body = String)
    )
)]
pub async fn verify_vote(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
    Json(payload): Json<VerifyVotePayload>,
) -> AppResult<StatusCode> {
    // Fetch election data
    let election = sqlx::query!(
        r#"
            SELECT id, public_key, crs,secret_key,specification,election_type FROM election
            WHERE external_election_id = $1
        "#,
        election_id
    )
    .fetch_one(&dbpool)
    .await
    .map_err(|e| (StatusCode::NOT_FOUND, format!("Election not found: {}", e)))?;

    // Deserialize keys
    let public_key = deserialize_data(&election.public_key, "public key")?;
    let secret_key: tfhe::ClientKey = deserialize_data(&election.secret_key, "secret key")?;
    let server_key = tfhe::ServerKey::new(&secret_key);
    let crs = deserialize_data(&election.crs, "CRS")?;

    set_server_key(server_key);

    // Deserialize the proven ciphertext list
    let proven_list: ProvenCompactCiphertextList = bincode::deserialize(&payload.encrypted_vote)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Failed to deserialize vote: {}", e),
            )
        })?;

    // Verify the proof
    let expander = proven_list
        .verify_and_expand(&crs, &public_key, ENCRYPTION_METADATA)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Vote verification failed: {}", e),
            )
        })?;

    // Extract the encrypted votes from the expander
    let mut encrypted_votes: Vec<FheUint8> = Vec::new();
    let mut idx = 0;
    while let Ok(Some(vote_entry)) = expander.get::<FheUint8>(idx) {
        encrypted_votes.push(vote_entry);
        idx += 1;
    }

    // Parse specifications from database
    let specification_value = election.specification.ok_or((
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

    let election_type = election.election_type.unwrap_or(0);

    // Perform verification based on election_type
    if election_type == 0 {
        // Election Type 0: Each entry must be 0 or 1

        // Validation 1: Check each vote entry is <= 1
        for (idx, vote_entry) in encrypted_votes.iter().enumerate() {
            let is_valid = vote_entry.le(1u8);
            let is_valid_decrypted: bool = is_valid.decrypt(&secret_key);

            if !is_valid_decrypted {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Vote entry at position {} is greater than 1", idx),
                ));
            }
        }

        // Validation 2: Check sum of entries within each specification group
        let mut offset = 0;
        for (spec_idx, spec) in specifications.iter().enumerate() {
            let can_count = spec.can_count as usize;

            // Check if we have enough votes for this specification
            if offset + can_count > encrypted_votes.len() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Specification {} (group {}) requires {} votes, but only {} votes available from position {}",
                        spec_idx,
                        spec.can_group_no,
                        can_count,
                        encrypted_votes.len() - offset,
                        offset
                    ),
                ));
            }

            // Calculate the sum for this specification group
            let group_votes = &encrypted_votes[offset..offset + can_count];

            if !group_votes.is_empty() {
                let mut partial_sum = group_votes[0].clone();
                for vote_entry in group_votes.iter().skip(1) {
                    partial_sum = partial_sum + vote_entry;
                }

                // Check if partial_sum >= min_vote
                let is_ge_min = partial_sum.ge(spec.min_vote as u8);
                let is_ge_min_decrypted: bool = is_ge_min.decrypt(&secret_key);

                if !is_ge_min_decrypted {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Vote group {} (specification {}) sum is less than minimum allowed ({})",
                            spec.can_group_no, spec_idx, spec.min_vote
                        ),
                    ));
                }

                // Check if partial_sum <= max_vote
                let is_le_max = partial_sum.le(spec.max_vote as u8);
                let is_le_max_decrypted: bool = is_le_max.decrypt(&secret_key);

                if !is_le_max_decrypted {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Vote group {} (specification {}) sum is greater than maximum allowed ({})",
                            spec.can_group_no, spec_idx, spec.max_vote
                        ),
                    ));
                }
            }

            offset += can_count;
        }

        // Verify that all votes have been accounted for
        if offset != encrypted_votes.len() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "Vote count mismatch: expected {} votes based on specifications, but received {}",
                    offset,
                    encrypted_votes.len()
                ),
            ));
        }
    } else if election_type == 1 {
        // Election Type 1: Each entry must be between 0 and share_count

        // Validation 1: Check sum within each specification group is between 0 and share_count
        let mut offset = 0;
        for (spec_idx, spec) in specifications.iter().enumerate() {
            let can_count = spec.can_count as usize;

            // Check if we have enough votes for this specification
            if offset + can_count > encrypted_votes.len() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Specification {} (group {}) requires {} votes, but only {} votes available from position {}",
                        spec_idx,
                        spec.can_group_no,
                        can_count,
                        encrypted_votes.len() - offset,
                        offset
                    ),
                ));
            }

            // Calculate the sum for this specification group
            let group_votes = &encrypted_votes[offset..offset + can_count];

            if !group_votes.is_empty() {
                let mut partial_sum = group_votes[0].clone();
                for vote_entry in group_votes.iter().skip(1) {
                    partial_sum = partial_sum + vote_entry;
                }

                // Check if partial_sum >= 0 (always true for unsigned, but kept for clarity)
                // Check if partial_sum <= share_count
                let is_le_share = partial_sum.le(payload.share_count as u8);
                let is_le_share_decrypted: bool = is_le_share.decrypt(&secret_key);

                if !is_le_share_decrypted {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Vote group {} (specification {}) sum is greater than share_count ({})",
                            spec.can_group_no, spec_idx, payload.share_count
                        ),
                    ));
                }
            }

            offset += can_count;
        }

        // Verify that all votes have been accounted for
        if offset != encrypted_votes.len() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "Vote count mismatch: expected {} votes based on specifications, but received {}",
                    offset,
                    encrypted_votes.len()
                ),
            ));
        }

        // Validation 2: Convert to binary vector and check against min/max_vote for each specification

        // Create encrypted constants for 0 and 1
        let encrypted_zero = FheUint8::try_encrypt(0u8, &secret_key).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to encrypt constant 0: {}", e),
            )
        })?;

        let encrypted_one = FheUint8::try_encrypt(1u8, &secret_key).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to encrypt constant 1: {}", e),
            )
        })?;

        // Convert votes to binary (0 if zero, 1 if non-zero)
        let mut binary_votes: Vec<FheUint8> = Vec::new();
        for vote_entry in &encrypted_votes {
            // Check if vote_entry == 0
            let is_zero = vote_entry.eq(0u8);
            // Use ternary: if is_zero then encrypted_zero else encrypted_one
            let binary_vote = is_zero.select(&encrypted_zero, &encrypted_one);
            binary_votes.push(binary_vote);
        }

        // Check binary sum for each specification group
        offset = 0;
        for (spec_idx, spec) in specifications.iter().enumerate() {
            let can_count = spec.can_count as usize;
            let group_votes = &binary_votes[offset..offset + can_count];

            if !group_votes.is_empty() {
                let mut partial_sum = group_votes[0].clone();
                for vote_entry in group_votes.iter().skip(1) {
                    partial_sum = partial_sum + vote_entry;
                }

                // Check if partial_sum >= min_vote
                let is_ge_min = partial_sum.ge(spec.min_vote as u8);
                let is_ge_min_decrypted: bool = is_ge_min.decrypt(&secret_key);

                if !is_ge_min_decrypted {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Vote group {} (specification {}) binary sum is less than minimum allowed ({})",
                            spec.can_group_no, spec_idx, spec.min_vote
                        ),
                    ));
                }

                // Check if partial_sum <= max_vote
                let is_le_max = partial_sum.le(spec.max_vote as u8);
                let is_le_max_decrypted: bool = is_le_max.decrypt(&secret_key);

                if !is_le_max_decrypted {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Vote group {} (specification {}) binary sum is greater than maximum allowed ({})",
                            spec.can_group_no, spec_idx, spec.max_vote
                        ),
                    ));
                }
            }

            offset += can_count;
        }
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Unsupported election_type: {}", election_type),
        ));
    }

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

#[utoipa::path(
    post,
    path = "/test_vote/{election_id}",
    tag = "Vote",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    request_body = TestVotePayload,
    responses(
        (status = 201, description = "Test vote submitted successfully"),
        (status = 400, description = "Invalid vote data", body = String),
        (status = 404, description = "Election not found", body = String)
    )
)]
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
