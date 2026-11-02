//! The attempt life cycle on the Interface's requests (`src/Design.md` §4–5, BA-15): start, stop
//! and cancel the current attempt, the participants' eligibility proofs and, in no-chain mode,
//! the published leaf list.
//!
//! Start, stop and cancel run on [`crate::elections::transitions`], whose rustdoc holds their
//! **Proposed** rules (atomicity, audit, refusal codes); the start does not freeze yet (#143).
//! The eligibility proof and the leaf list are stubs that answer 501 until #143 builds them. The
//! conformance tests are `tests/starting_conformance.rs`.
//!
//! **Proposed** (#37, the owner confirms in the issue MR):
//! - **Start** (`ready → starting`, one DB transaction, actor `interface`): refused with a 409
//!   `authorities_missing` whose message gives the number of configured authorities without a
//!   credential and never their external IDs, while any has none ([SM-25], BA-19; exclusion with
//!   the Interface's confirmation is #60); refused with a 409 when *t* exceeds *n*, the
//!   authorities plus Core-API (BA-19), and with a 409 when the tally width cannot be represented
//!   ([BT-10]); a refused start writes nothing. A start that succeeds has, when it returns,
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
//!   the query (P1); 409 while the attempt is in `ready`; one identical 404 for an unknown
//!   participant and for one outside the tree.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use protocol::ids::ElectionId;
use serde::Deserialize;
use utoipa::ToSchema;

use super::{AppState, RequestId, record_attempt_id};
use crate::elections::transitions::{self, Actor, Edge, Lifecycle, Transitioned};
use crate::error::{ApiError, ApiPath, ErrorBody};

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
    let lifecycle = Lifecycle::no_chain(state.db.clone(), signer);
    let actor = Actor::Interface { request_id };
    Ok(Json(lifecycle.run(attempt, edge, actor).await?))
}

/// The answer of every stub.
fn pending() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ErrorBody {
            error: "not_implemented".into(),
            message: "pending #37".into(),
        }),
    )
}

/// Body of `POST /v1/elections/{election_id}/eligibility-proof`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // read once the handler is built (#37)
pub struct ProofRequest {
    /// The participant's opaque external ID.
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
}

/// Starts the current attempt: `ready → starting`, once every configured authority has a
/// credential (409 `authorities_missing` with their number, never their IDs: [SM-25], BA-19) and
/// *t* is at most *n*, the authorities plus Core-API (409 `threshold_above_parties`). A refused
/// start writes nothing. The freeze, the tree, *W* and the board's `initialize` come with #143.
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
        (status = 409, description = "not_ready, authorities_missing or threshold_above_parties", body = ErrorBody),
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
/// credential, weight, leaf and `merkle_proof` (`protocol::merkle::EligibilityProof`), byte
/// strings `0x` and lowercase hex ([EL-10]).
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/eligibility-proof",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = ProofRequest,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The participant's proof"),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election, or no such participant in the tree", body = ErrorBody),
        (status = 409, description = "The attempt is in ready", body = ErrorBody),
        (status = 501, description = "Pending #37", body = ErrorBody)
    )
)]
pub async fn eligibility_proof() -> (StatusCode, Json<ErrorBody>) {
    pending()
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
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such no-chain attempt, or not frozen yet", body = ErrorBody),
        (status = 501, description = "Pending #37", body = ErrorBody)
    )
)]
pub async fn leaf_list() -> (StatusCode, Json<ErrorBody>) {
    pending()
}
