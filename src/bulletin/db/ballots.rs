//! No-chain ballot guards and the application ballot mirror, both derived from the signed log.

use alloy_primitives::{Address, B256};
use alloy_sol_types::{SolType, sol_data};
use protocol::board::{
    Ballot, BallotStatus, BallotSubmission, BallotVerification, BoardEntry, Configuration,
    inline_strategy,
};
use protocol::merkle::{Role, leaf};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{BoardError, BoardResult, internal, mirror_id};
use crate::registry::freeze::blob;

#[cfg(test)]
mod tests;

/// The leaf and index are the first two words after the ABI tuple offset. The guard skips the
/// remaining fields, including the credential, proof and ballot bytes.
const BALLOT_KEY: std::ops::Range<usize> = 32..96;
type BallotKey = (sol_data::FixedBytes<32>, sol_data::Uint<64>);

/// Locates the signed entry by the second ABI field, using the ballot-index expression index.
#[cfg(feature = "insecure-dev")]
pub(super) async fn entry_seq(pool: &sqlx::PgPool, attempt: Uuid, index: u64) -> BoardResult<u64> {
    let word = sol_data::Uint::<64>::abi_encode(&index);
    let seq: i64 = sqlx::query_scalar(
        "SELECT seq FROM board_entry
         WHERE attempt_id = $1 AND kind = 'ballot' AND substring(payload FROM 65 FOR 32) = $2",
    )
    .bind(attempt)
    .bind(word)
    .fetch_optional(pool)
    .await
    .map_err(internal)?
    .ok_or_else(|| internal("committed ballot index missing"))?;
    u64::try_from(seq).map_err(internal)
}

/// Builds and authenticates the candidate record for both intake and the final append
/// ([BS-03], [BS-04], [BS-13], [DF-20], [DF-21], [SM-35]).
pub(super) fn authenticate(
    board_id: Address,
    config: &Configuration,
    submission: &BallotSubmission,
) -> BoardResult<Ballot> {
    let voter = leaf(
        submission.role,
        submission.kind,
        &submission.credential,
        submission.weight,
    );
    if submission.role != Role::Voter
        || voter.is_zero()
        || config.parties.iter().any(|party| party.leaf == voter)
    {
        return Err(BoardError::PartyLeaf);
    }
    // BA-11 keeps ballots inline even for an off-chain election.
    let data = blob(
        inline_strategy(config.config.storageStrategy),
        &submission.bytes,
    );
    let ballot = Ballot {
        leaf: voter,
        index: 0,
        payloadHash: data.hash,
        role: submission.role.into(),
        kind: submission.kind.into(),
        weight: submission.weight,
        boardId: board_id,
        credential: submission.credential.clone(),
        merkleProof: submission.proof.clone(),
        data,
        payload: submission.bytes.clone(),
    };
    if !ballot.has_valid_proof(config.eligibility.root) {
        return Err(BoardError::NotEligible);
    }
    if !ballot.has_valid_signature(&submission.signature) {
        return Err(BoardError::InvalidSignature);
    }
    Ok(ballot)
}

struct BallotRecord {
    leaf: B256,
    status: BallotStatus,
}

fn code(status: BallotStatus) -> i16 {
    i16::from(u8::from(status))
}

fn ballot_key(payload: &[u8]) -> BoardResult<(B256, u64)> {
    let key = payload
        .get(BALLOT_KEY)
        .ok_or_else(|| internal("short ballot header"))?;
    BallotKey::abi_decode_params_validate(key).map_err(internal)
}

/// Ensures the index covers the head for ballots and verifications. Replays only after an
/// upgrade or when restoring the guard state. Called under the same lock as the append.
pub(super) async fn refresh(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<()> {
    let (head, projected): (Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT (SELECT seq FROM board_entry
                 WHERE attempt_id = $1 AND kind IN ('ballot', 'ballot_verification')
                 ORDER BY seq DESC LIMIT 1),
                (SELECT log_seq FROM db_board_ballot_checkpoint WHERE attempt_id = $1)",
    )
    .bind(attempt)
    .fetch_one(&mut *conn)
    .await
    .map_err(internal)?;
    let Some(head) = head else {
        return Ok(());
    };
    if projected == Some(head) {
        return Ok(());
    }

    let ballots = replay(conn, attempt).await?;
    sqlx::query("DELETE FROM db_board_ballot_state WHERE attempt_id = $1")
        .bind(attempt)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    let leaves: Vec<&[u8]> = ballots
        .iter()
        .map(|ballot| ballot.leaf.as_slice())
        .collect();
    let statuses: Vec<i16> = ballots.iter().map(|ballot| code(ballot.status)).collect();
    sqlx::query(
        "INSERT INTO db_board_ballot_state (attempt_id, ballot_index, leaf, status)
         SELECT $1, ordinality - 1, leaf, status
         FROM unnest($2::bytea[], $3::smallint[]) WITH ORDINALITY AS b(leaf, status, ordinality)",
    )
    .bind(attempt)
    .bind(leaves)
    .bind(statuses)
    .execute(&mut *conn)
    .await
    .map_err(internal)?;
    checkpoint(conn, attempt, head).await
}

/// Moves the guard checkpoint in the same transaction as the corresponding signed append.
pub(super) async fn checkpoint(
    conn: &mut PgConnection,
    attempt: Uuid,
    seq: i64,
) -> BoardResult<()> {
    sqlx::query(
        "INSERT INTO db_board_ballot_checkpoint (attempt_id, log_seq) VALUES ($1, $2)
         ON CONFLICT (attempt_id) DO UPDATE SET log_seq = EXCLUDED.log_seq",
    )
    .bind(attempt)
    .bind(seq)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

/// Checks the current guard projection without taking the append lock. A stale or absent
/// projection is repaired by the final append, which checks the guards again [BS-15] [BS-16] [BS-23].
#[cfg(feature = "insecure-dev")]
pub(super) async fn preflight(
    pool: &sqlx::PgPool,
    attempt: Uuid,
    voter: B256,
    cap: u16,
) -> BoardResult<()> {
    if let Some(state) = leaf_state(pool, attempt, voter, true).await? {
        check_leaf_guards(state, cap)?;
    }
    Ok(())
}

async fn leaf_state<'e>(
    db: impl sqlx::PgExecutor<'e>,
    attempt: Uuid,
    voter: B256,
    require_current: bool,
) -> BoardResult<Option<(i64, bool)>> {
    sqlx::query_as(
        "SELECT count(*), coalesce(bool_and(status = $3), true)
         FROM db_board_ballot_state WHERE attempt_id = $1 AND leaf = $2
         HAVING NOT $4 OR
             (SELECT log_seq FROM db_board_ballot_checkpoint WHERE attempt_id = $1)
             IS NOT DISTINCT FROM
             (SELECT seq FROM board_entry WHERE attempt_id = $1
              AND kind IN ('ballot', 'ballot_verification') ORDER BY seq DESC LIMIT 1)",
    )
    .bind(attempt)
    .bind(voter.as_slice())
    .bind(code(BallotStatus::Rejected))
    .bind(require_current)
    .fetch_optional(db)
    .await
    .map_err(internal)
}

fn check_leaf_guards((count, all_rejected): (i64, bool), cap: u16) -> BoardResult<()> {
    if count >= i64::from(cap) {
        return Err(BoardError::CapReached);
    }
    if !all_rejected {
        return Err(BoardError::RevotePolicy);
    }
    Ok(())
}

/// Checks the single-policy cap and re-voting for this leaf, and reads the next index
/// ([BS-15], [BS-16], [BS-23]). The attempt lock serializes the following append.
pub(super) async fn admit(
    conn: &mut PgConnection,
    attempt: Uuid,
    voter: B256,
    cap: u16,
) -> BoardResult<u64> {
    let state = leaf_state(&mut *conn, attempt, voter, false)
        .await?
        .ok_or_else(|| internal("missing ballot guard state"))?;
    check_leaf_guards(state, cap)?;

    let last: Option<i64> = sqlx::query_scalar(
        "SELECT ballot_index FROM db_board_ballot_state WHERE attempt_id = $1
         ORDER BY ballot_index DESC LIMIT 1",
    )
    .bind(attempt)
    .fetch_optional(conn)
    .await
    .map_err(internal)?;
    last.map_or(Ok(0), |index| {
        u64::try_from(index)
            .map(|index| index + 1)
            .map_err(internal)
    })
}

/// Adds the logged ballot to the guard projection.
pub(super) async fn index_ballot(
    conn: &mut PgConnection,
    attempt: Uuid,
    payload: &[u8],
) -> BoardResult<()> {
    let (voter, index) = ballot_key(payload)?;
    sqlx::query(
        "INSERT INTO db_board_ballot_state (attempt_id, ballot_index, leaf, status)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(attempt)
    .bind(i64::try_from(index).map_err(internal)?)
    .bind(voter.as_slice())
    .bind(code(BallotStatus::Pending))
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

pub(super) async fn has_pending(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM db_board_ballot_state WHERE attempt_id = $1 AND status = $2)",
    )
    .bind(attempt)
    .bind(code(BallotStatus::Pending))
    .fetch_one(conn)
    .await
    .map_err(internal)
}

/// Canonical counted indices under `single` (BA-20 point 6).
pub(super) async fn counted_indices(
    conn: &mut PgConnection,
    attempt: Uuid,
) -> BoardResult<Vec<u64>> {
    let indices: Vec<i64> = sqlx::query_scalar(
        "SELECT ballot_index FROM db_board_ballot_state WHERE attempt_id = $1 AND status = $2
         ORDER BY ballot_index",
    )
    .bind(attempt)
    .bind(code(BallotStatus::Verified))
    .fetch_all(conn)
    .await
    .map_err(internal)?;
    indices
        .into_iter()
        .map(|index| u64::try_from(index).map_err(internal))
        .collect()
}

/// Updates only the named pending rows ([SM-36]). Any refusal rolls the entire transaction back.
pub(super) async fn verify(
    conn: &mut PgConnection,
    attempt: Uuid,
    batch: &BallotVerification,
) -> BoardResult<()> {
    check_batch_shape(batch)?;
    for ((&index, &status), &witness) in batch
        .indices
        .iter()
        .zip(&batch.statuses)
        .zip(&batch.witnesses)
    {
        let index = i64::try_from(index).map_err(|_| BoardError::UnknownBallot)?;
        let current: i16 = sqlx::query_scalar(
            "SELECT status FROM db_board_ballot_state WHERE attempt_id = $1 AND ballot_index = $2",
        )
        .bind(attempt)
        .bind(index)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?
        .ok_or(BoardError::UnknownBallot)?;
        if current != code(BallotStatus::Pending) {
            return Err(BoardError::FinalStatus);
        }
        let status = final_status(status, witness)?;
        sqlx::query(
            "UPDATE db_board_ballot_state SET status = $3 WHERE attempt_id = $1 AND ballot_index = $2",
        )
        .bind(attempt)
        .bind(index)
        .bind(code(status))
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    }
    Ok(())
}

fn check_batch_shape(batch: &BallotVerification) -> BoardResult<()> {
    if batch.indices.len() != batch.statuses.len() || batch.indices.len() != batch.witnesses.len() {
        return Err(BoardError::InvalidPayload(
            "verification batch lengths differ",
        ));
    }
    Ok(())
}

fn final_status(status: u8, witness: u64) -> BoardResult<BallotStatus> {
    match BallotStatus::try_from(status) {
        Ok(BallotStatus::Rejected) => Ok(BallotStatus::Rejected),
        Ok(BallotStatus::Verified) if witness == 0 => Ok(BallotStatus::Verified),
        _ => Err(BoardError::InvalidPayload(
            "invalid ballot status or witness",
        )),
    }
}

/// Replays ballot records and status batches in log order while the caller holds the board lock.
async fn replay(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<Vec<BallotRecord>> {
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
fn apply_verification(ballots: &mut [BallotRecord], batch: &BallotVerification) -> BoardResult<()> {
    check_batch_shape(batch)?;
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
        ballot.status = final_status(status, witness)?;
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
    let id = mirror_id(entry)?;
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
             WHERE attempt_id = $1 AND board_index = $2 AND status = 'on_chain'",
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
            return Err(internal("pending ballot mirror row missing"));
        }
    }
    Ok(())
}
