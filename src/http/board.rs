//! Election data: the no-chain board log (`src/Design.md` §4, data formats §6, ADR-0067 point 1).
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35): pages of at most [`MAX_LIMIT`]
//! entries, [`MAX_LIMIT`] by default; `limit` outside `1..=MAX_LIMIT` is a 400.

use alloy_primitives::{B256, Bytes, FixedBytes};
use axum::Json;
use axum::extract::State;
use protocol::board::BoardEntry;
use protocol::ids::AttemptId;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{AppState, record_attempt_id};
use crate::bulletin::DbBoard;
use crate::error::{ApiError, ApiPath, ApiQuery, ErrorBody};

/// The largest page `GET /v1/attempts/{attempt_id}/board` serves.
pub const MAX_LIMIT: u32 = 256;

/// Query of `GET /v1/attempts/{attempt_id}/board`.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogQuery {
    /// The first `seq` to return; 0 by default.
    from_seq: Option<u64>,
    /// How many entries at most, 1 to 256; 256 by default.
    limit: Option<u32>,
}

/// Body of `GET /v1/attempts/{attempt_id}/board`: one page of the log, with what a client needs
/// to check it with `protocol::board::verify_log` ([DF-14]). Byte strings are `0x` and lowercase
/// hex ([DF-19]).
#[derive(Serialize, ToSchema)]
pub struct BoardLog {
    /// The no-chain board ID, which stands for the BBSC address (data formats §5).
    #[schema(value_type = String, example = "0x00000000000000000192f4a87b3c7d2e8f1a3b4c")]
    board_id: FixedBytes<20>,
    /// The operator whose EIP-191 signature every entry carries, from the configuration entry;
    /// absent while the log is empty.
    #[schema(value_type = Option<String>)]
    operator: Option<FixedBytes<20>>,
    /// Always true: a no-chain election is a test election ([DF-15]).
    test_election: bool,
    /// The log's last entry when the page was read; absent while the log is empty.
    head: Option<Head>,
    /// Entries from `from_seq` on, in order, none after `head`.
    entries: Vec<Entry>,
}

/// The last entry of a log.
#[derive(Serialize, ToSchema)]
pub struct Head {
    /// Its `seq`.
    seq: u64,
    /// Its `entry_hash`.
    #[schema(value_type = String)]
    entry_hash: B256,
}

/// One board entry, every field of data formats §6.
#[derive(Serialize, ToSchema)]
pub struct Entry {
    /// Position in the log, from 0.
    seq: u64,
    /// `entry_hash` of entry `seq − 1`; zero for the first.
    #[schema(value_type = String)]
    prev_hash: B256,
    /// Entry kind code (data formats §6).
    kind: u8,
    /// `abi.encode` of the entry's payload struct.
    #[schema(value_type = String)]
    payload: Bytes,
    /// Core's clock, Unix seconds.
    timestamp: u64,
    /// `board_entry_hash` of the fields above.
    #[schema(value_type = String)]
    entry_hash: B256,
    /// The operator's EIP-191 signature over `entry_hash` (`r‖s‖v`).
    #[schema(value_type = String)]
    signature: Bytes,
    /// Kind-2 ballot signatures use the no-chain ballot signature hash over attempt and leaf
    /// metadata and the ballot hash ([DF-20], [DF-21]). DKG messages, partials and attestations
    /// use `keccak256(payload)` ([DF-13]). Core's own entries have no submitter signature.
    #[schema(value_type = Option<String>)]
    submitter_signature: Option<Bytes>,
}

impl From<BoardEntry> for Entry {
    fn from(e: BoardEntry) -> Self {
        Self {
            seq: e.seq,
            prev_hash: e.prev_hash,
            kind: e.kind,
            payload: e.payload,
            timestamp: e.timestamp,
            entry_hash: e.entry_hash,
            signature: e.signature,
            submitter_signature: e.submitter_signature,
        }
    }
}

/// The board log of a no-chain attempt, with every signature, so callers verify it themselves
/// ([DF-14]) and see it is a test election ([DF-15]).
///
/// ❓ Open on #35: whether key-holder agents and verifiers may read the log without a Main API
/// token. Until that is decided it sits behind the Main API Bearer check.
#[utoipa::path(
    get,
    path = "/v1/attempts/{attempt_id}/board",
    tag = "Election data",
    params(
        ("attempt_id" = String, Path, description = "The attempt's UUID v7, hyphenated lowercase"),
        LogQuery
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "A page of the log", body = BoardLog),
        (status = 400, description = "Invalid attempt ID or query", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such attempt, or not a no-chain attempt", body = ErrorBody)
    )
)]
pub async fn log(
    State(state): State<AppState>,
    ApiPath(attempt): ApiPath<AttemptId>,
    ApiQuery(query): ApiQuery<LogQuery>,
) -> Result<Json<BoardLog>, ApiError> {
    record_attempt_id(attempt);
    let limit = query.limit.unwrap_or(MAX_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::BadRequest(format!(
            "limit must be 1 to {MAX_LIMIT}"
        )));
    }
    let no_chain: Option<bool> = sqlx::query_scalar(
        "SELECT e.target = 'none' FROM election_attempt a
         JOIN election e ON e.id = a.election_id WHERE a.id = $1",
    )
    .bind(Uuid::from(attempt))
    .fetch_optional(&state.db)
    .await
    .map_err(ApiError::internal)?;
    if no_chain != Some(true) {
        return Err(ApiError::NotFound("no such no-chain attempt".into()));
    }

    let page = DbBoard::page(&state.db, attempt, query.from_seq.unwrap_or(0), limit).await?;
    Ok(Json(BoardLog {
        board_id: attempt.board_id().0,
        operator: page.operator.map(|a| a.0),
        test_election: true,
        head: page.head.map(|(seq, entry_hash)| Head { seq, entry_hash }),
        entries: page.entries.into_iter().map(Entry::from).collect(),
    }))
}
