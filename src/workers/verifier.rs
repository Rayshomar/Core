//! Background verification for signed no-chain boards under `single`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::{self, FuturesUnordered};
use protocol::board::{Ballot, BallotStatus, BallotVerification};
use protocol::fhe::Error as ProofError;
use protocol::ids::AttemptId;
use sqlx::PgPool;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use uuid::Uuid;

use crate::bulletin::{BoardError, BoardResult, BulletinBoard};
use crate::dkg::{Coordinator, ballots::VerifyError};
use crate::elections::transitions::Lifecycle;
use crate::error::ApiError;

const BATCH_SIZE: i64 = 16;
const FLUSH_DELAY: Duration = Duration::from_millis(100);
const EAGER_FLUSH_SECONDS: u64 = 1;
pub(crate) const RECOVERY_INTERVAL: Duration = Duration::from_secs(1);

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
    completed_pass: Option<Arc<Notify>>,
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
            completed_pass: None,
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

    /// Observes completed background passes in conformance cases.
    #[doc(hidden)]
    pub fn with_completed_pass(mut self, completed: Arc<Notify>) -> Self {
        self.completed_pass = Some(completed);
        self
    }

    /// Wakes when intake commits a ballot [BS-19] and polls for missed or external appends.
    #[doc(hidden)]
    pub async fn run(self, every: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut active = HashSet::new();
        let mut jobs = FuturesUnordered::new();
        loop {
            let discover = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                Some(attempt) = jobs.next() => {
                    active.remove(&attempt);
                    false
                }
                _ = self.keys.wait_for_committed_ballot() => true,
                _ = interval.tick() => true,
            };
            if discover {
                match self.pending_attempts().await {
                    Ok(attempts) => {
                        for attempt in attempts {
                            if active.insert(attempt) {
                                let verifier = &self;
                                jobs.push(async move {
                                    verifier.verify_attempt(attempt).await;
                                    attempt
                                });
                            }
                        }
                    }
                    Err(error) => tracing::warn!(%error, "ballot verifier discovery failed"),
                }
            }
            if active.is_empty()
                && let Some(completed) = &self.completed_pass
            {
                completed.notify_one();
            }
        }
        while jobs.next().await.is_some() {}
    }

    /// Processes pending indices in bounded batches [BS-19] [BS-24]. Each pass starts at the
    /// beginning of the pending set, so retries and restarts need no durable worker cursor.
    pub async fn tick(&self) -> Result<(), ApiError> {
        stream::iter(self.pending_attempts().await?)
            .for_each_concurrent(None, |attempt| self.verify_attempt(attempt))
            .await;
        Ok(())
    }

    async fn pending_attempts(&self) -> Result<Vec<AttemptId>, ApiError> {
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
        attempts
            .into_iter()
            .map(|id| AttemptId::try_from(id).map_err(ApiError::internal))
            .collect()
    }

    // Keep an independent cursor per attempt so key and payload reads can overlap [BS-19].
    async fn verify_attempt(&self, attempt: AttemptId) {
        let mut after = -1;
        loop {
            match self.verify_page(attempt, after).await {
                Ok(Some(last)) => after = last,
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(attempt_id = %attempt, %error, "ballot verification will retry");
                    break;
                }
            }
        }
    }

    async fn verify_page(&self, attempt: AttemptId, after: i64) -> Result<Option<i64>, ApiError> {
        let source = self.keys.ballot_board(attempt);
        let Some(cutoff) = source.verification_cutoff().await? else {
            return Ok(None);
        };
        let indices = source.pending_indices(after, BATCH_SIZE).await?;
        let next = indices
            .last()
            .copied()
            .filter(|_| indices.len() == BATCH_SIZE as usize);
        let mut verdicts = Vec::with_capacity(indices.len());
        let mut setup_error = None;
        let mut flush_at = Instant::now();
        let board = self.lifecycle.ballot_board(attempt);
        for index in indices {
            let Some(remaining) = self.keys.verification_remaining(cutoff) else {
                return Ok(None);
            };
            if remaining <= EAGER_FLUSH_SECONDS && !flush(board.as_ref(), &mut verdicts).await? {
                return Ok(None);
            }

            let index = u64::try_from(index).map_err(ApiError::internal)?;
            let work = async {
                if self.keys.verification_remaining(cutoff).is_none() {
                    return Ok(None);
                }
                match source.recorded_ballot(index).await {
                    Ok(ballot) => self.verify_committed(attempt, ballot, cutoff).await,
                    Err(error) => {
                        tracing::warn!(attempt_id = %attempt, index, %error, "could not read committed ballot");
                        Ok(None)
                    }
                }
            };
            tokio::pin!(work);
            // A slow read, slot wait or proof must not hold completed verdicts until page end.
            let result = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(flush_at), if !verdicts.is_empty() => {
                    if !flush(board.as_ref(), &mut verdicts).await? {
                        return Ok(None);
                    }
                    work.await
                }
                result = &mut work => result,
            };
            match result {
                Ok(Some(verdict)) => {
                    if verdicts.is_empty() {
                        flush_at = Instant::now() + FLUSH_DELAY;
                    }
                    verdicts.push(verdict);
                }
                Ok(None) => {}
                Err(error) => {
                    setup_error = Some(error);
                    break;
                }
            }
        }

        if !flush(board.as_ref(), &mut verdicts).await? {
            return Ok(None);
        }
        setup_error.map_or(Ok(next), Err)
    }

    async fn verify_committed(
        &self,
        attempt: AttemptId,
        mut ballot: Ballot,
        cutoff: u64,
    ) -> Result<Option<Verdict>, ApiError> {
        let index = ballot.index;
        ballot.payload = match self.committed_bytes(&ballot).await {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(attempt_id = %attempt, index, %error, "could not fetch committed ballot");
                return Ok(None);
            }
        };
        let verified = self
            .keys
            .verify_committed_ballot(attempt, ballot, cutoff, self.probe.clone())
            .await;
        verdict(index, verified)
    }

    /// Checks size and Keccak against the signed inline reference before invoking TFHE [DF-05].
    async fn committed_bytes(&self, ballot: &Ballot) -> Result<Bytes, ApiError> {
        let reference = &ballot.data;
        if !matches!(reference.strategy, 1 | 2)
            || !reference.uri.is_empty()
            || ballot.payloadHash != reference.hash
        {
            return Err(ApiError::internal(std::io::Error::other(
                "invalid committed ballot reference",
            )));
        }
        let bytes = match &self.fetch {
            Some(fetch) => fetch(ballot.clone()).await?,
            None => ballot.payload.clone(),
        };
        if !reference.matches(&bytes) {
            return Err(ApiError::internal(std::io::Error::other(
                "committed ballot size or hash mismatch",
            )));
        }
        Ok(bytes)
    }
}

fn verdict(index: u64, result: Result<(), VerifyError>) -> Result<Option<Verdict>, ApiError> {
    let reason = match result {
        Ok(()) => {
            return Ok(Some(Verdict {
                index,
                status: BallotStatus::Verified,
                witness: 0,
            }));
        }
        Err(VerifyError::DeadlinePassed) => return Ok(None),
        Err(VerifyError::Setup(error)) => return Err(error),
        Err(VerifyError::Invalid(error)) => Rejection::try_from(error)?,
        Err(VerifyError::Panicked) => Rejection::Unwind,
    };
    Ok(Some(Verdict {
        index,
        status: BallotStatus::Rejected,
        witness: reason as u64,
    }))
}

async fn flush(board: &dyn BulletinBoard, verdicts: &mut Vec<Verdict>) -> Result<bool, ApiError> {
    match post_batch(board, verdicts).await {
        Ok(()) => {
            verdicts.clear();
            Ok(true)
        }
        Err(BoardError::DeadlinePassed | BoardError::WrongPhase(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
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
