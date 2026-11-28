//! Ballot state from the signed log and its projections into the `ballot` table.

use alloy_primitives::B256;
use alloy_sol_types::{SolType, sol_data};
use protocol::board::{Ballot, BallotStatus, BallotVerification, BoardEntry};
use serde_json::json;
use sqlx::PgConnection;
use uuid::{Builder, Uuid};

use super::{BoardError, BoardResult, internal};

#[cfg(test)]
mod tests;

/// The leaf and index are the first two words after the ABI tuple offset. The guard skips the
/// remaining fields, including the credential, proof and ballot bytes.
const BALLOT_KEY: std::ops::Range<usize> = 32..96;
type BallotKey = (sol_data::FixedBytes<32>, sol_data::Uint<64>);

pub(super) struct BallotRecord {
    pub(super) leaf: B256,
    pub(super) status: BallotStatus,
}

/// Replays ballot records and status batches in log order while the caller holds the board lock.
pub(super) async fn read(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<Vec<BallotRecord>> {
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT kind, CASE WHEN kind = 'ballot' THEN substring(payload FROM $2 FOR $3)
                           ELSE payload END
         FROM board_entry WHERE attempt_id = $1 AND kind IN ('ballot', 'ballot_verification')
         ORDER BY seq",
    )
    .bind(attempt)
    .bind(BALLOT_KEY.start as i32 + 1)
    .bind(BALLOT_KEY.len() as i32)
    .fetch_all(conn)
    .await
    .map_err(internal)?;

    let mut ballots = Vec::new();
    for (kind, payload) in rows {
        if kind == "ballot" {
            let (leaf, index) =
                BallotKey::abi_decode_params_validate(&payload).map_err(internal)?;
            if index != ballots.len() as u64 {
                return Err(internal("nonconsecutive ballot index in board log"));
            }
            ballots.push(BallotRecord {
                leaf,
                status: BallotStatus::Pending,
            });
        } else {
            let batch = BallotVerification::abi_decode(&payload).map_err(internal)?;
            apply_verification(&mut ballots, &batch).map_err(internal)?;
        }
    }
    Ok(ballots)
}

/// Applies a batch to transaction-local state ([SM-36]). A caller discards the state on error,
/// so a repeated index is a final status and a later failure cannot publish earlier changes.
pub(super) fn apply_verification(
    ballots: &mut [BallotRecord],
    batch: &BallotVerification,
) -> BoardResult<()> {
    if batch.indices.len() != batch.statuses.len() || batch.indices.len() != batch.witnesses.len() {
        return Err(BoardError::InvalidPayload(
            "verification batch lengths differ",
        ));
    }
    for ((&index, &status), &witness) in batch
        .indices
        .iter()
        .zip(&batch.statuses)
        .zip(&batch.witnesses)
    {
        let ballot = usize::try_from(index)
            .ok()
            .and_then(|i| ballots.get_mut(i))
            .ok_or(BoardError::UnknownBallot)?;
        if ballot.status != BallotStatus::Pending {
            return Err(BoardError::FinalStatus);
        }
        ballot.status = match BallotStatus::try_from(status) {
            Ok(BallotStatus::Rejected) => BallotStatus::Rejected,
            Ok(BallotStatus::Verified) if witness == 0 => BallotStatus::Verified,
            _ => {
                return Err(BoardError::InvalidPayload(
                    "invalid ballot status or witness",
                ));
            }
        };
    }
    Ok(())
}

/// Projects one ballot entry. IDs and timestamps are deterministic for log replay (P2).
pub(super) async fn mirror_ballot(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
) -> BoardResult<()> {
    let ballot = Ballot::abi_decode(&entry.payload).map_err(internal)?;
    let mut random_bytes = [0; 10];
    random_bytes.copy_from_slice(&entry.entry_hash[..10]);
    let millis = entry
        .timestamp
        .checked_mul(1_000)
        .ok_or_else(|| internal("ballot timestamp overflows milliseconds"))?;
    let id = Builder::from_unix_timestamp_millis(millis, &random_bytes).into_uuid();
    let payload_ref = json!({
        "strategy": ballot.data.strategy,
        "hash": ballot.data.hash,
        "size": ballot.data.size,
        "uri": ballot.data.uri,
    });
    sqlx::query(
        "INSERT INTO ballot (id, attempt_id, leaf, participant_id, board_index, payload_hash,
                             payload, payload_ref, source, status, created_at, updated_at)
         VALUES ($1, $2, $3, (SELECT participant_id FROM eligibility WHERE attempt_id = $2 AND leaf = $3),
                 $4, $5, $6, $7, 'external', 'on_chain', to_timestamp($8), to_timestamp($8))",
    )
    .bind(id)
    .bind(attempt)
    .bind(ballot.leaf.as_slice())
    .bind(i64::try_from(ballot.index).map_err(internal)?)
    .bind(ballot.payloadHash.as_slice())
    .bind(ballot.payload.as_ref())
    .bind(payload_ref)
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

/// Projects one verification entry. The `single` policy has no skip witnesses ([SM-36]).
pub(super) async fn mirror_verification(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
) -> BoardResult<()> {
    let batch = BallotVerification::abi_decode(&entry.payload).map_err(internal)?;
    let timestamp = i64::try_from(entry.timestamp).map_err(internal)?;
    for ((index, status), witness) in batch
        .indices
        .into_iter()
        .zip(batch.statuses)
        .zip(batch.witnesses)
    {
        let (status, reason) = match BallotStatus::try_from(status) {
            Ok(BallotStatus::Verified) => ("verified", None),
            Ok(BallotStatus::Rejected) => ("rejected", Some(witness.to_string())),
            _ => return Err(internal("unexpected final status in verification entry")),
        };
        let result = sqlx::query(
            "UPDATE ballot SET status = $3::text::ballot_status, reject_reason = $4,
                               skip_witness_index = NULL, updated_at = to_timestamp($5)
             WHERE attempt_id = $1 AND board_index = $2",
        )
        .bind(attempt)
        .bind(i64::try_from(index).map_err(internal)?)
        .bind(status)
        .bind(reason)
        .bind(timestamp)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
        if result.rows_affected() != 1 {
            return Err(internal("ballot mirror row missing"));
        }
    }
    Ok(())
}
