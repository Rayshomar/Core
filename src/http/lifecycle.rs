//! The attempt life cycle on the Interface's requests (`src/Design.md` §4–5, BA-15): start, stop
//! and cancel the current attempt, the participants' eligibility proofs and, in no-chain mode,
//! the published leaf list.
//!
//! Start, stop and cancel run on [`crate::elections::transitions`], whose rustdoc holds their
//! **Proposed** rules (atomicity, audit, refusal codes, the Starting step); the freeze is
//! [`crate::registry::freeze`]. The conformance tests are `tests/starting_conformance.rs`.
//!
//! **Proposed** (#37, the owner confirms in the issue MR):
//! - **Start** (`ready → starting`, one DB transaction, actor `interface`): refused with a 409
//!   `authorities_missing` whose message gives the number of configured authorities without a
//!   credential and never their external IDs, while any has none ([SM-25], BA-19; exclusion with
//!   the Interface's confirmation is #60); refused with a 409 when *t* exceeds *n*, the
//!   authorities plus Core-API (BA-19), and with a 409 `tally_width_unrepresentable` when the
//!   tally width cannot be represented ([BT-10]); a refused start writes nothing. A start that succeeds has, when it returns,
//!   frozen the participants: an `eligibility` row with leaf, `leaf_index` (the position in the
//!   sorted leaf list) and proof for each participant with a credential, voters without one left
//!   out; written `eligibility_root`, `leaf_list_ref` and `tally_width` to the attempt; given the
//!   authorities their `party_index`; and initialized the board ([DF-15]).
//! - **Leaf weight:** a voter's stored `weight`, 0 for an authority; `weight_max` is the largest
//!   voter leaf weight, and *W* is `protocol::ballot::min_tally_width(voter leaves, weight_max,
//!   value_max)`.
//! - **Party list:** the authorities in ascending leaf order (party indexes 1 … n−1, written to
//!   `participant.party_index`), Core-API last as party *n* with leaf zero, kind 2 and its
//!   operator address.
//! - **Leaf list:** the bytes of `protocol::merkle::encode_leaf_list`, stored when Core-API
//!   freezes (they outlive the erasure of the identity mapping, so they are never rebuilt from
//!   `participant`); `leaf_list_ref` holds their BlobRef as `{strategy, hash, size, uri}`, `hash`
//!   `0x` and lowercase hex. On an EVM board they travel in `initialize`'s calldata (#52).
//! - **Cancel** in `ready`, `starting` and `in_progress` only (BA-15 point 4), else a 409; after
//!   `initialize` it appends the board's `cancel` transition.
//! - **Eligibility proof:** the external ID and role travel in the JSON body, never in the path or
//!   the query (P1); 409 `not_frozen` while the attempt is in `ready`; one identical 404 for an
//!   unknown participant and for one outside the tree.

use alloy_primitives::{B256, Bytes};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use protocol::ids::{AttemptId, ElectionId};
use protocol::merkle::{self, verify_proof};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::registration::core_instance_id;
use super::{AppState, RequestId, record_attempt_id};
use crate::elections::transitions::{self, Actor, Edge, Lifecycle, Transitioned};
use crate::error::{ApiError, ApiJson, ApiPath, ErrorBody};
use crate::registry::freeze::{kind_of, leaf_weight, role_of};

/// Runs `edge` on `election`'s current attempt for the Interface; 503 without an operator key,
/// which signs the board's entries.
async fn request(
    state: &AppState,
    election: ElectionId,
    RequestId(request_id): RequestId,
    edge: Edge,
) -> Result<Json<Transitioned>, ApiError> {
    let signer = state
        .secrets
        .as_ref()
        .and_then(|s| s.operator_signer.clone())
        .ok_or_else(|| ApiError::ServiceUnavailable("no operator key is configured".into()))?;
    let attempt = transitions::current_attempt(&state.db, election.into()).await?;
    record_attempt_id(attempt);
    let lifecycle = match &state.lifecycle {
        Some(lifecycle) => lifecycle.clone(),
        None => Lifecycle::no_chain(state.db.clone(), signer, core_instance_id(state)?)
            .with_wasm(state.wasm.clone()),
    };
    let actor = Actor::Interface { request_id };
    Ok(Json(lifecycle.run(attempt, edge, actor).await?))
}

/// Body of `POST /v1/elections/{election_id}/eligibility-proof`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProofRequest {
    /// The participant's opaque external ID.
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
}

/// A participant's eligibility proof ([EL-10]): their leaf's fields, the leaf, its position and
/// proof, and the root it verifies against. Byte strings are `0x` and lowercase hex ([DF-19]).
#[derive(Serialize, ToSchema)]
pub struct Proof {
    /// `voter` or `authority`.
    pub role: String,
    /// `p256`, `secp256k1` or `eoa`.
    pub kind: String,
    /// The registered credential.
    #[schema(value_type = String)]
    pub credential: Bytes,
    /// The leaf weight: the voter's weight, 0 for an authority.
    pub weight: u64,
    /// `keccak256(keccak256(abi.encode(role, kind, credential, weight)))` ([DF-17]).
    #[schema(value_type = String)]
    pub leaf: B256,
    /// Position in the sorted leaf list.
    pub leaf_index: u32,
    /// Siblings from the leaf to the root.
    #[schema(value_type = Vec<String>)]
    pub merkle_proof: Vec<B256>,
    /// The attempt's eligibility root.
    #[schema(value_type = String)]
    pub root: B256,
}

/// Starts the current attempt: `ready → starting`, once every configured authority has a
/// credential (409 `authorities_missing` with their number, never their IDs: [SM-25], BA-19) and
/// *t* is at most *n*, the authorities plus Core-API (409 `threshold_above_parties`). The start
/// freezes the participants: the eligibility tree and proofs ([EL-10]), the leaf list and *W*
/// ([BT-10], 409 `tally_width_unrepresentable`), then initializes the board ([DF-15]).
/// A saved configuration with *q* = 1 requires the development backend at start ([TD-02],
/// 409 `dkg_backend_required`). A refused start writes nothing.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/start",
    tag = "Life cycle",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The attempt's number and its state, starting", body = Transitioned),
        (status = 400, description = "Invalid election ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody),
        (status = 409, description = "not_ready, authorities_missing, threshold_above_parties, tally_width_unrepresentable or dkg_backend_required", body = ErrorBody),
        (status = 503, description = "No operator key is configured", body = ErrorBody)
    )
)]
pub async fn start(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    ApiPath(election): ApiPath<ElectionId>,
) -> Result<Json<Transitioned>, ApiError> {
    request(&state, election, id, Edge::Start).await
}

/// Stops the current attempt before its end time: `in_progress → stopped` and the board's `stop`.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/stop",
    tag = "Life cycle",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The attempt's number and its state, stopped", body = Transitioned),
        (status = 400, description = "Invalid election ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody),
        (status = 409, description = "not_in_progress, or the board refuses", body = ErrorBody),
        (status = 503, description = "No operator key is configured", body = ErrorBody)
    )
)]
pub async fn stop(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    ApiPath(election): ApiPath<ElectionId>,
) -> Result<Json<Transitioned>, ApiError> {
    request(&state, election, id, Edge::Stop).await
}

/// Cancels the current attempt, in `ready`, `starting` or `in_progress` only (BA-15 point 4);
/// once the board is initialized, with the board's `cancel`.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/cancel",
    tag = "Life cycle",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The attempt's number and its state, cancelled", body = Transitioned),
        (status = 400, description = "Invalid election ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody),
        (status = 409, description = "cancel_not_allowed (from stopped on), or the board refuses", body = ErrorBody),
        (status = 503, description = "No operator key is configured", body = ErrorBody)
    )
)]
pub async fn cancel(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    ApiPath(election): ApiPath<ElectionId>,
) -> Result<Json<Transitioned>, ApiError> {
    request(&state, election, id, Edge::Cancel).await
}

/// A participant's eligibility proof for the current attempt, once frozen: role, kind,
/// credential, weight, leaf, `leaf_index`, `merkle_proof` (`protocol::merkle::EligibilityProof`)
/// and root, byte strings `0x` and lowercase hex ([EL-10], [DF-19]). The external ID and role
/// travel in the body (P1); an unknown participant and one outside the tree get the same 404.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/eligibility-proof",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = ProofRequest,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The participant's proof", body = Proof),
        (status = 400, description = "Invalid election ID or body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election, or no such participant in the tree", body = ErrorBody),
        (status = 409, description = "not_frozen: the attempt is in ready", body = ErrorBody),
        (status = 422, description = "role is not voter or authority", body = ErrorBody)
    )
)]
pub async fn eligibility_proof(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<ProofRequest>,
) -> Result<Json<Proof>, ApiError> {
    let role = role_of(&body.role).map_err(|_| ApiError::Unprocessable {
        code: "validation_failed",
        message: "role: must be voter or authority".into(),
    })?;
    let current: Option<(Uuid, String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT a.id, a.state::text, a.eligibility_root
         FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id WHERE e.id = $1",
    )
    .bind(Uuid::from(election))
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let (attempt, attempt_state, root) =
        current.ok_or_else(|| ApiError::NotFound("no such election".into()))?;
    record_attempt_id(AttemptId::try_from(attempt).map_err(ApiError::internal)?);
    if attempt_state == "ready" {
        return Err(ApiError::Refused {
            code: "not_frozen",
            message: "the attempt is in ready".into(),
        });
    }
    let not_in_tree = || ApiError::NotFound("no such participant in the tree".into());
    let root = root.ok_or_else(not_in_tree)?;

    type Row = (String, Vec<u8>, i64, Vec<u8>, i32, Vec<Vec<u8>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT p.credential_kind::text, p.credential, p.weight, l.leaf, l.leaf_index, l.proof
         FROM eligibility l JOIN participant p ON p.id = l.participant_id
         WHERE l.attempt_id = $1 AND p.external_id = $2 AND p.role = $3::text::participant_role",
    )
    .bind(attempt)
    .bind(&body.external_id)
    .bind(&body.role)
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let (kind, credential, weight, leaf, leaf_index, proof) = row.ok_or_else(not_in_tree)?;

    let b256 = |v: &[u8]| B256::try_from(v).map_err(ApiError::internal);
    let weight = leaf_weight(role, weight)?;
    let leaf = b256(&leaf)?;
    let root = b256(&root)?;
    let merkle_proof = proof
        .iter()
        .map(|p| b256(p))
        .collect::<Result<Vec<_>, _>>()?;
    // [EL-10]: never serve a proof that does not lead from these fields to the root.
    if merkle::leaf(role, kind_of(&kind)?, &credential, weight) != leaf
        || !verify_proof(root, leaf, &merkle_proof)
    {
        return Err(ApiError::internal(std::io::Error::other(
            "a stored proof does not verify",
        )));
    }
    Ok(Json(Proof {
        role: body.role,
        kind,
        credential: credential.into(),
        weight,
        leaf,
        leaf_index: u32::try_from(leaf_index).map_err(ApiError::internal)?,
        merkle_proof,
        root,
    }))
}

/// The published leaf list of a no-chain attempt (`application/octet-stream`), the bytes its
/// `leaf_list_ref` references ([DF-05]).
#[utoipa::path(
    get,
    path = "/v1/attempts/{attempt_id}/leaf-list",
    tag = "Election data",
    params(("attempt_id" = String, Path, description = "The attempt's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The leaf-list bytes", content_type = "application/octet-stream"),
        (status = 400, description = "Invalid attempt ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such no-chain attempt, or not frozen yet", body = ErrorBody)
    )
)]
pub async fn leaf_list(
    State(state): State<AppState>,
    ApiPath(attempt): ApiPath<AttemptId>,
) -> Result<impl IntoResponse, ApiError> {
    record_attempt_id(attempt);
    let bytes: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "SELECT a.leaf_list FROM election_attempt a JOIN election e ON e.id = a.election_id
         WHERE a.id = $1 AND e.target = 'none'",
    )
    .bind(Uuid::from(attempt))
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?;
    let bytes = bytes
        .flatten()
        .ok_or_else(|| ApiError::NotFound("no such no-chain attempt, or not frozen yet".into()))?;
    Ok(([(CONTENT_TYPE, "application/octet-stream")], bytes))
}
