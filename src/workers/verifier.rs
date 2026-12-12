//! Background verification for signed no-chain boards under `single`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use futures_util::future::BoxFuture;
use protocol::board::{Ballot, BallotStatus, BallotVerification};
use protocol::fhe::Error as ProofError;
use protocol::ids::AttemptId;
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::bulletin::{BoardError, BoardResult, BulletinBoard};
use crate::dkg::{Coordinator, ballots::VerifyError};
use crate::elections::transitions::Lifecycle;
use crate::error::ApiError;

const BATCH_SIZE: i64 = 16;

/// Fetches the bytes of a committed ballot.
pub type FetchBallot =
    Arc<dyn Fn(Ballot) -> BoxFuture<'static, Result<Bytes, ApiError>> + Send + Sync>;

/// Probe called within the unwind boundary of blocking ballot verification.
pub type VerifyProbe = Arc<dyn Fn(B256) + Send + Sync>;

/// Verifies pending ballots and posts final statuses [BS-19] [SM-36].
///
/// In the no-chain verification entry, a verified ballot uses witness zero. The rejection
/// witnesses map to `protocol::fhe::Error` as follows: 1 for `TooLarge`, 2 for `Malformed`
/// (including noncanonical serialization), 3 for `NotConformant` (including the proof setting),
/// and 4 for `ProofRejected`. Witness 5 records a caught unwind during ballot verification.
/// Unavailable or inconsistent bytes and attempt setup errors are retried [BS-19] [DF-05].
pub struct Verifier {
    db: PgPool,
    lifecycle: Lifecycle,
    keys: Arc<Coordinator>,
    fetch: Option<FetchBallot>,
    probe: Option<VerifyProbe>,
}

struct Verdict {
    index: u64,
    status: BallotStatus,
    witness: u64,
}

#[repr(u64)]
enum Rejection {
    TooLarge = 1,
    Malformed = 2,
    NotConformant = 3,
    ProofRejected = 4,
    Unwind = 5,
}

impl TryFrom<ProofError> for Rejection {
    type Error = ApiError;

    fn try_from(error: ProofError) -> Result<Self, Self::Error> {
        match error {
            ProofError::TooLarge => Ok(Self::TooLarge),
            ProofError::Malformed => Ok(Self::Malformed),
            ProofError::NotConformant => Ok(Self::NotConformant),
            ProofError::ProofRejected => Ok(Self::ProofRejected),
            other => Err(ApiError::internal(other)),
        }
    }
}

impl Verifier {
    /// Creates a worker over the attempt boards and the public-key cache.
    pub fn new(db: PgPool, lifecycle: Lifecycle, keys: Arc<Coordinator>) -> Self {
        Self {
            db,
            lifecycle,
            keys,
            fetch: None,
            probe: None,
        }
    }

    /// Supplies a controlled fetch for conformance cases.
    #[doc(hidden)]
    pub fn with_fetch(mut self, fetch: FetchBallot) -> Self {
        self.fetch = Some(fetch);
        self
    }

    /// Supplies a controlled verification probe for conformance cases.
    #[doc(hidden)]
    pub fn with_probe(mut self, probe: VerifyProbe) -> Self {
        self.probe = Some(probe);
        self
    }

    /// Runs independently of the scheduler so a proof or artifact read cannot hold up deadlines.
    pub(crate) async fn run(self, every: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = interval.tick() => {}
            }
            if let Err(error) = self.tick().await {
                tracing::warn!(%error, "ballot verifier tick failed");
            }
        }
    }

    /// Processes pending indices in bounded batches [BS-19] [BS-24]. Each pass starts at the
    /// beginning of the pending set, so retries and restarts need no durable worker cursor.
    pub async fn tick(&self) -> Result<(), ApiError> {
        let attempts: Vec<Uuid> = sqlx::query_scalar(
            "SELECT a.id FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id
             WHERE e.target = 'none' AND e.revote_policy = 'single'
             AND a.state IN ('in_progress', 'stopped')
             AND EXISTS (SELECT 1 FROM ballot b WHERE b.attempt_id = a.id AND b.status = 'on_chain')
             ORDER BY a.id",
        )
        .fetch_all(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let mut pages: VecDeque<_> = attempts.into_iter().map(|id| (id, -1)).collect();
        while let Some((id, after)) = pages.pop_front() {
            let attempt = AttemptId::try_from(id).map_err(ApiError::internal)?;
            match self.verify_page(attempt, after).await {
                Ok(Some(last)) => pages.push_back((id, last)),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(attempt_id = %attempt, %error, "ballot verification will retry");
                }
            }
        }
        Ok(())
    }

    async fn verify_page(&self, attempt: AttemptId, after: i64) -> Result<Option<i64>, ApiError> {
        let source = self.keys.ballot_board(attempt);
        if !source.verification_open().await? {
            return Ok(None);
        }
        let indices = source.pending_indices(after, BATCH_SIZE).await?;
        let next = indices
            .last()
            .copied()
            .filter(|_| indices.len() == BATCH_SIZE as usize);
        let mut verdicts = Vec::with_capacity(indices.len());
        let mut setup_error = None;
        for index in indices {
            let index = u64::try_from(index).map_err(ApiError::internal)?;
            let ballot = match source.recorded_ballot(index).await {
                Ok(ballot) => ballot,
                Err(error) => {
                    tracing::warn!(attempt_id = %attempt, index, %error, "could not read committed ballot");
                    continue;
                }
            };
            match self.verify_committed(attempt, ballot).await {
                Ok(Some(verdict)) => verdicts.push(verdict),
                Ok(None) => {}
                Err(error) => {
                    setup_error = Some(error);
                    break;
                }
            }
        }

        let board = self.lifecycle.ballot_board(attempt);
        match post_batch(board.as_ref(), &verdicts).await {
            Ok(()) => setup_error.map_or(Ok(next), Err),
            Err(BoardError::DeadlinePassed | BoardError::WrongPhase(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    async fn verify_committed(
        &self,
        attempt: AttemptId,
        ballot: Ballot,
    ) -> Result<Option<Verdict>, ApiError> {
        let (index, leaf, hash) = (ballot.index, ballot.leaf, ballot.payloadHash);
        let bytes = match self.committed_bytes(ballot).await {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(attempt_id = %attempt, index, %error, "could not fetch committed ballot");
                return Ok(None);
            }
        };
        let probe = self.probe.clone();
        let verified = self
            .keys
            .verify_ballot(attempt, leaf, hash, bytes, move || {
                if let Some(probe) = probe {
                    probe(leaf);
                }
            })
            .await;
        verdict(index, verified).map(Some)
    }

    /// Checks size and Keccak against the signed inline reference before invoking TFHE [DF-05].
    async fn committed_bytes(&self, ballot: Ballot) -> Result<Bytes, ApiError> {
        let reference = ballot.data.clone();
        if !matches!(reference.strategy, 1 | 2)
            || !reference.uri.is_empty()
            || ballot.payloadHash != reference.hash
        {
            return Err(ApiError::internal(std::io::Error::other(
                "invalid committed ballot reference",
            )));
        }
        let bytes = match &self.fetch {
            Some(fetch) => fetch(ballot).await?,
            None => ballot.payload,
        };
        if !reference.matches(&bytes) {
            return Err(ApiError::internal(std::io::Error::other(
                "committed ballot size or hash mismatch",
            )));
        }
        Ok(bytes)
    }
}

fn verdict(index: u64, result: Result<(), VerifyError>) -> Result<Verdict, ApiError> {
    let reason = match result {
        Ok(()) => {
            return Ok(Verdict {
                index,
                status: BallotStatus::Verified,
                witness: 0,
            });
        }
        Err(VerifyError::Setup(error)) => return Err(error),
        Err(VerifyError::Invalid(error)) => Rejection::try_from(error)?,
        Err(VerifyError::Panicked) => Rejection::Unwind,
    };
    Ok(Verdict {
        index,
        status: BallotStatus::Rejected,
        witness: reason as u64,
    })
}

async fn post_batch(board: &dyn BulletinBoard, verdicts: &[Verdict]) -> BoardResult<()> {
    if verdicts.is_empty() {
        return Ok(());
    }
    match board.post_verification(batch(verdicts)).await {
        Ok(_) => return Ok(()),
        Err(BoardError::FinalStatus) => {}
        Err(error) => return Err(error),
    }
    // A concurrent append makes the whole batch stale. Resubmit checked verdicts separately
    // so the board can accept every still-pending index without overwriting a final status.
    for verdict in verdicts {
        match board
            .post_verification(batch(std::slice::from_ref(verdict)))
            .await
        {
            Ok(_) | Err(BoardError::FinalStatus) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn batch(verdicts: &[Verdict]) -> BallotVerification {
    BallotVerification {
        indices: verdicts.iter().map(|v| v.index).collect(),
        statuses: verdicts.iter().map(|v| u8::from(v.status)).collect(),
        witnesses: verdicts.iter().map(|v| v.witness).collect(),
    }
}
