//! Native no-chain authority transport. Admission stays with the signed board.
use alloy_primitives::Bytes;
use alloy_sol_types::SolValue;
use axum::{
    Json,
    extract::State,
    http::{StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
};
use protocol::{
    ballot::{Params, SingleChoice},
    board::{DkgMessage, PartialDecryption},
    ids::AttemptId,
};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{AppState, record_attempt_id};
use crate::{
    bulletin::Submitter,
    error::{ApiError, ApiJson, ApiPath, ErrorBody},
};

/// Canonical ballot parameters during DKG, before keys exist. Check the signed BlobRef [KG-08].
#[utoipa::path(get, path = "/v1/attempts/{attempt_id}/ballot-params", tag = "Election data",
    params(("attempt_id" = String, Path, description = "No-chain attempt UUID v7")),
    security(("bearer" = [])),
    responses((status = 200, description = "Canonical parameter bytes", content_type = "application/octet-stream"),
        (status = 404, description = "No frozen no-chain attempt", body = ErrorBody)))]
pub(super) async fn params(
    State(state): State<AppState>,
    ApiPath(attempt): ApiPath<AttemptId>,
) -> Result<impl IntoResponse, ApiError> {
    record_attempt_id(attempt);
    let params: sqlx::types::Json<SingleChoice> = sqlx::query_scalar(
        "SELECT e.ballot_params FROM election_attempt a JOIN election e ON e.id = a.election_id
         WHERE a.id = $1 AND e.target = 'none' AND a.leaf_list IS NOT NULL AND e.ballot_type = 'single_choice/v1'")
        .bind(Uuid::from(attempt)).fetch_optional(&state.db).await.map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::NotFound("no frozen no-chain ballot parameters".into()))?;
    Ok((
        [(CONTENT_TYPE, "application/octet-stream")],
        Params::SingleChoice(params.0).param_bytes(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Contribution {
    /// Board kind 4 (DKG) or 7 (partial decryption).
    kind: u8,
    /// Canonical ABI board payload as hex.
    #[schema(value_type = String)]
    payload: Bytes,
    /// Authority credential signature over keccak256(payload).
    #[schema(value_type = String)]
    signature: Bytes,
}

/// Append a signed development authority contribution [DF-13] [KG-10] [TD-11].
/// The bearer allows access to the test board. Only a party signature can authorize the append.
#[utoipa::path(post, path = "/v1/attempts/{attempt_id}/authority", tag = "Election data",
    params(("attempt_id" = String, Path, description = "No-chain attempt UUID v7")),
    security(("bearer" = [])), request_body = Contribution,
    responses((status = 201, description = "Appended to the signed board", body = String),
        (status = 400, description = "Invalid contribution", body = ErrorBody),
        (status = 403, description = "Invalid party or signature", body = ErrorBody),
        (status = 409, description = "Wrong phase, deadline or duplicate", body = ErrorBody),
        (status = 503, description = "Development backend unavailable", body = ErrorBody)))]
pub(super) async fn submit(
    State(state): State<AppState>,
    ApiPath(attempt): ApiPath<AttemptId>,
    ApiJson(body): ApiJson<Contribution>,
) -> Result<(StatusCode, Json<String>), ApiError> {
    record_attempt_id(attempt);
    let lifecycle = state
        .lifecycle
        .filter(|l| l.allows_single_attestation())
        .ok_or_else(|| ApiError::ServiceUnavailable("development backend unavailable".into()))?;
    let board = lifecycle.ballot_board(attempt);
    let invalid = || ApiError::BadRequest("invalid authority payload".into());
    let party = Submitter::Party {
        signature: body.signature,
    };
    let receipt = match body.kind {
        4 => {
            let message = DkgMessage::abi_decode_validate(&body.payload).map_err(|_| invalid())?;
            if message.round != 0 || message.abi_encode() != body.payload {
                return Err(invalid());
            }
            board.post_dkg_message(message, party).await?
        }
        7 => {
            let partial =
                PartialDecryption::abi_decode_validate(&body.payload).map_err(|_| invalid())?;
            if partial.abi_encode() != body.payload {
                return Err(invalid());
            }
            board.post_partial(partial, party).await?
        }
        _ => return Err(invalid()),
    };
    Ok((StatusCode::CREATED, Json(receipt.entry_hash.to_string())))
}
