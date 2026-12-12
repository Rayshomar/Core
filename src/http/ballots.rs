//! Voting support for signed no-chain ballots (ballot submission §7).

use alloy_primitives::{B256, Bytes};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use protocol::board::BallotSubmission;
use protocol::encoding::CredentialKind;
use protocol::ids::AttemptId;
use protocol::merkle::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{AppState, record_attempt_id};
use crate::error::{ApiError, ApiJson, ApiPath, ErrorBody};

/// JSON space for hex ciphertext at the largest supported shape and the signed envelope.
pub(super) const MAX_BODY: usize = 96 * 1024;

/// The client-signed wire format of a no-chain ballot [DF-19] [DF-20] [DF-21].
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedBallot {
    /// Voter role code (1).
    role: u8,
    /// Signing credential kind (1 for P-256, 2 for secp256k1).
    kind: u8,
    /// The leaf's registered credential in lowercase 0x hex.
    #[schema(value_type = String)]
    #[serde(with = "protocol::ids::strict_hex")]
    credential: Bytes,
    /// The weight from the leaf.
    weight: u64,
    /// Sibling hashes from the attempt's eligibility proof, in lowercase 0x hex.
    #[schema(value_type = Vec<String>)]
    merkle_proof: Vec<ProofNode>,
    /// The safe-serialized proven compact ciphertext list, in lowercase 0x hex.
    #[schema(value_type = String)]
    #[serde(with = "protocol::ids::strict_hex")]
    ct: Bytes,
    /// The voter's signature over the no-chain ballot digest, in lowercase 0x hex.
    #[schema(value_type = String)]
    #[serde(with = "protocol::ids::strict_hex")]
    signature: Bytes,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ProofNode(#[serde(with = "protocol::ids::strict_hex")] B256);

/// Receipt from the committed no-chain board append.
#[derive(Serialize, ToSchema)]
pub(super) struct BallotReceipt {
    /// The entry's sequence number.
    seq: u64,
    /// The committed entry hash.
    #[schema(value_type = String)]
    entry_hash: B256,
    /// The board head at the commit.
    #[schema(value_type = String)]
    head_hash: B256,
    /// Core's operator signature over the entry hash (secp256k1, EIP-191).
    #[schema(value_type = String)]
    signature: Bytes,
}

/// Authenticates the submission with its voter signature and eligibility proof [DF-20].
/// Applies [BS-21] before expensive proof verification and returns the board's signed receipt.
#[utoipa::path(
    post,
    path = "/v1/attempts/{attempt_id}/ballots",
    tag = "Voting support",
    description = "Submit an eligible, signed ballot to a no-chain development attempt. The request +        body limit is 96 KiB. The provisional decoded ciphertext limit for the frozen ballot type +        and TFHE parameter set is 20 KiB plus 32 bytes per block (one block per single-choice +        candidate), pending the #66 benchmarks. A successful append records a pending ballot.",
    params(("attempt_id" = String, Path, description = "The attempt's UUID v7, hyphenated lowercase")),
    request_body = SignedBallot,
    responses(
        (status = 201, description = "Ballot appended", body = BallotReceipt),
        (status = 400, description = "Malformed input or invalid ciphertext or proof", body = ErrorBody),
        (status = 403, description = "Invalid voter signature or eligibility", body = ErrorBody),
        (status = 404, description = "No such no-chain attempt", body = ErrorBody),
        (status = 409, description = "Voting closed, ballot cap reached or re-voting refused", body = ErrorBody),
        (status = 413, description = "JSON body or decoded ciphertext exceeds its limit", body = ErrorBody),
        (status = 500, description = "Board or verification setup failed", body = ErrorBody),
        (status = 503, description = "Ballot intake is unavailable or proof verification is busy", body = ErrorBody)
    )
)]
pub(super) async fn submit(
    State(state): State<AppState>,
    ApiPath(attempt): ApiPath<AttemptId>,
    ApiJson(body): ApiJson<SignedBallot>,
) -> Result<(StatusCode, Json<BallotReceipt>), ApiError> {
    record_attempt_id(attempt);
    let ballot = BallotSubmission {
        role: Role::try_from(body.role)
            .map_err(|_| ApiError::BadRequest("invalid ballot role".into()))?,
        kind: CredentialKind::try_from(body.kind)
            .map_err(|_| ApiError::BadRequest("invalid ballot credential kind".into()))?,
        credential: body.credential,
        weight: body.weight,
        proof: body.merkle_proof.into_iter().map(|node| node.0).collect(),
        bytes: body.ct,
        signature: body.signature,
    };
    let lifecycle = state
        .lifecycle
        .ok_or_else(|| ApiError::ServiceUnavailable("ballot intake is unavailable".into()))?;
    let receipt = lifecycle.submit_no_chain_ballot(attempt, ballot).await?;
    Ok((
        StatusCode::CREATED,
        Json(BallotReceipt {
            seq: receipt.seq,
            entry_hash: receipt.entry_hash,
            head_hash: receipt.head_hash,
            signature: receipt.signature,
        }),
    ))
}

#[derive(Deserialize)]
pub(super) struct StatusPath {
    attempt_id: AttemptId,
    #[serde(with = "protocol::ids::strict_hex")]
    leaf: B256,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum RecordedStatus {
    Pending,
    Verified,
    Rejected,
}

/// A recorded ballot's status for the requested attempt and leaf [SM-36].
#[derive(Serialize, ToSchema)]
pub(super) struct BallotStatusRecord {
    /// The consecutive board index.
    index: u64,
    /// Keccak256 of the ciphertext in lowercase 0x hex.
    #[schema(value_type = String)]
    payload_hash: B256,
    /// The board's pending or write-once final status.
    status: RecordedStatus,
    /// The board's rejection witness as a decimal string, if rejected.
    reject_reason: Option<String>,
}

/// Reads recorded no-chain ballots for one leaf, in board-index order.
#[utoipa::path(
    get,
    path = "/v1/attempts/{attempt_id}/ballots/{leaf}",
    tag = "Voting support",
    params(
        ("attempt_id" = String, Path, description = "The attempt's UUID v7, hyphenated lowercase"),
        ("leaf" = String, Path, description = "The 32-byte submitting leaf in lowercase 0x hex")
    ),
    responses(
        (status = 200, description = "Recorded ballots, empty when the leaf has no ballot", body = Vec<BallotStatusRecord>),
        (status = 400, description = "Invalid attempt ID or leaf", body = ErrorBody),
        (status = 404, description = "No such no-chain attempt", body = ErrorBody),
        (status = 500, description = "Ballot status read failed", body = ErrorBody)
    )
)]
pub(super) async fn status(
    State(state): State<AppState>,
    ApiPath(path): ApiPath<StatusPath>,
) -> Result<Json<Vec<BallotStatusRecord>>, ApiError> {
    record_attempt_id(path.attempt_id);
    let attempt = Uuid::from(path.attempt_id);
    let no_chain: Option<bool> = sqlx::query_scalar(
        "SELECT e.target = 'none' FROM election_attempt a
         JOIN election e ON e.id = a.election_id WHERE a.id = $1",
    )
    .bind(attempt)
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?;
    if no_chain != Some(true) {
        return Err(ApiError::NotFound("no such no-chain attempt".into()));
    }

    let rows: Vec<(i64, Vec<u8>, String, Option<String>)> = sqlx::query_as(
        "SELECT board_index, payload_hash, status::text, reject_reason FROM ballot
         WHERE attempt_id = $1 AND leaf = $2 AND board_index IS NOT NULL
           AND status IN ('on_chain', 'verified', 'rejected') ORDER BY board_index",
    )
    .bind(attempt)
    .bind(path.leaf.as_slice())
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let records = rows
        .into_iter()
        .map(|(index, hash, status, reason)| {
            let (status, reject_reason) = match status.as_str() {
                "on_chain" => (RecordedStatus::Pending, None),
                "verified" => (RecordedStatus::Verified, None),
                "rejected" => (RecordedStatus::Rejected, reason),
                _ => {
                    return Err(ApiError::internal(std::io::Error::other(
                        "unexpected ballot status",
                    )));
                }
            };
            Ok(BallotStatusRecord {
                index: u64::try_from(index).map_err(ApiError::internal)?,
                payload_hash: B256::try_from(&hash[..]).map_err(ApiError::internal)?,
                status,
                reject_reason,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(records))
}
