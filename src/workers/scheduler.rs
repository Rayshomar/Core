//! The Scheduler worker (`src/Design.md` §6): the time-driven transitions of each election's
//! current attempt, run through [`Lifecycle::run`] with actor `scheduler`.
//!
//! Each tick re-reads the DB and asks for at most one transition per attempt, so it is
//! restart-safe; two instances or a repeated tick never apply one twice, because the engine locks
//! the attempt and checks its state (a lost race is a refusal, logged at debug level). Time comes
//! from one injectable [`Clock`]; every deadline is computed from the durations of the election's
//! configuration, which cannot change once the attempt has left `ready`, and acted on only once
//! it has passed, never at or before it ([SM-38], the scheduler's side).
//!
//! **Proposed** (#37, the owner confirms in the issue MR):
//! - **Start time** ([EL-17]): an attempt in `ready` whose `start_at` is reached runs the same
//!   guarded start as the Main API. Held back by a missing authority, it stays in `ready`, nothing
//!   is written, a warning gives their number (never their external IDs) each time it changes, and
//!   the election read reports it as `missing_authorities`. Another refusal of the start
//!   (`threshold_above_parties`, `tally_width_unrepresentable`) is logged the same way.
//! - **Starting:** reconcile and resume the managed DKG against the signed round deadline
//!   ([KG-12]).
//! - **End time:** an attempt in `in_progress` after `end_at` is closed (board `close`).
//! - **Stopped:** a ballot is pending while its status is `on_chain` (on the board, no final
//!   status yet, `db/Design.md` §4.8). With none, the attempt moves to `finishing` and the
//!   [`TallyHook`] runs on its own pass for no-chain boards; with one still pending after
//!   `end_at` + `verification_window_secs`, it
//!   fails with `verification_timeout` ([BS-19], [BS-24], ADR-0067).
//! - **Finishing** uses the signed log's accepted entries in append order for `DbBoard`. Other
//!   boards use the mirrored tally, attestation and partial-decryption timestamps:
//!   - the tally row's `computed_at` records the board's `postTally` time. Until then the
//!     attestation deadline is unset;
//!   - fewer than *q* tally attestations of the posted cipher-tally hash by `postTally` +
//!     `attestation_window_secs`, or fewer than `min_counted` counted ballots (**Proposed**):
//!     `attestation_timeout`;
//!   - with a large enough tally, the decryption window opens at the *q*-th attestation.
//!     Fewer than *t* partials by its opening
//!     + `decryption_window_secs`: `threshold_not_reached`;
//!   - *t* or more, but no result hash with *q* result attestations by the decryption window's
//!     end + `result_window_secs`: `invalid_partials` ([SM-23], BA-23, ADR-0067). With *q* of
//!     them the scheduler waits for a posted result.
//!   - a posted no-chain result triggers lifecycle reconciliation and terminal custody cleanup
//!     ([SM-08]), independently of the Finishing passes. Core's first partial has its own pass
//!     so tally publication and result processing cannot delay it ([TD-11]).
//!
//!   Each outcome is the engine's `fail` edge: board `fail(reason)` and
//!   `election_attempt.failure_reason`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::stream::{self, FuturesUnordered, StreamExt};
use protocol::ids::AttemptId;
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::bulletin::DbBoard;
pub use crate::bulletin::{
    ATTESTATION_TIMEOUT, INVALID_PARTIALS, THRESHOLD_NOT_REACHED, VERIFICATION_TIMEOUT,
};
pub use crate::clock::{Clock, system_clock};
use crate::elections::transitions::{Actor, Edge, Lifecycle};
use crate::error::ApiError;
use crate::secrets::BoxFuture;

/// Advances a Finishing attempt. Implementations for no-chain boards can be called on retry
/// and after restart.
pub trait TallyHook: Send + Sync + fmt::Debug {
    /// Publishes the tally for an attempt in `finishing`.
    fn finishing(&self, attempt: AttemptId) -> BoxFuture<'_, ()>;

    /// Posts Core's first partial or processes the posted partials, on separate passes [TD-11].
    fn decryption(&self, _attempt: AttemptId, _core_posted: bool) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The hook when no tally backend is installed.
#[derive(Debug)]
pub struct NoTally;

impl TallyHook for NoTally {
    fn finishing(&self, _: AttemptId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The Scheduler worker.
pub struct Scheduler {
    db: PgPool,
    lifecycle: Lifecycle,
    clock: Clock,
    tally: Arc<dyn TallyHook>,
    /// The last refusal logged per held-back start, so a warning repeats only when it changes.
    held: Mutex<HashMap<Uuid, String>>,
}

/// The current attempt and the configuration a tick reads.
#[derive(sqlx::FromRow)]
struct Due {
    id: Uuid,
    state: String,
    has_db_board: bool,
    has_board_result: bool,
    start_at: i64,
    end_at: i64,
    threshold: i16,
    attestations_required: i16,
    min_counted: i32,
    verification_window_secs: i32,
    attestation_window_secs: i32,
    decryption_window_secs: i32,
    result_window_secs: i32,
}

// Leave capacity for normal lifecycle work and board admissions while ceremonies wait for I/O.
const STARTING_CONCURRENCY: usize = 2;

// Leave a first-partial slot available when an attempt waits for an off-chain tally [TD-11].
const CORE_PARTIAL_CONCURRENCY: usize = 2;

#[derive(Clone, Copy, Debug)]
enum Pass {
    Deadlines,
    Starting,
    DkgDeadlines,
    Finishing(FinishingWork),
}

#[derive(Clone, Copy, Debug)]
enum FinishingWork {
    Tally,
    CorePartial,
    Result,
}

impl Scheduler {
    /// The scheduler over `db`, running transitions on `lifecycle`, with time from `clock` and
    /// `tally` called for Finishing attempts.
    pub fn new(db: PgPool, lifecycle: Lifecycle, clock: Clock, tally: Arc<dyn TallyHook>) -> Self {
        Self {
            db,
            lifecycle,
            clock,
            tally,
            held: Mutex::default(),
        }
    }

    /// Ticks every `every` until `shutdown` turns true or its sender is dropped; a tick in
    /// progress finishes first.
    pub async fn run(self, every: Duration, shutdown: watch::Receiver<bool>) {
        tokio::join!(
            self.run_pass(every, shutdown.clone(), Pass::Deadlines),
            self.run_pass(every, shutdown.clone(), Pass::Starting),
            self.run_pass(every, shutdown.clone(), Pass::DkgDeadlines),
            self.run_pass(
                every,
                shutdown.clone(),
                Pass::Finishing(FinishingWork::Tally)
            ),
            self.run_core_partials(every, shutdown.clone()),
            self.run_pass(every, shutdown, Pass::Finishing(FinishingWork::Result)),
        );
        tracing::info!("scheduler stopped");
    }

    async fn run_pass(&self, every: Duration, mut shutdown: watch::Receiver<bool>, pass: Pass) {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            }
            let result = match pass {
                Pass::Deadlines => self.tick_pass(false).await.map(drop),
                Pass::Starting => self.tick_pass(true).await.map(drop),
                Pass::DkgDeadlines => self.tick_dkg_deadlines().await.map(drop),
                Pass::Finishing(work) => self.tick_finishing(work).await,
            };
            if let Err(error) = result {
                tracing::warn!(?pass, %error, "scheduler tick failed");
            }
        }
    }

    async fn run_core_partials(&self, every: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut active = HashSet::new();
        let mut queued = VecDeque::new();
        let mut jobs = FuturesUnordered::new();
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                Some(attempt) = jobs.next() => {
                    active.remove(&attempt);
                }
                _ = interval.tick(), if queued.is_empty() => {
                    match self.finishing_attempts(FinishingWork::CorePartial).await {
                        Ok(attempts) => queued.extend(attempts.into_iter().filter(|id| !active.contains(id))),
                        Err(error) => tracing::warn!(%error, "could not discover attempts awaiting Core's partial"),
                    }
                }
            }
            while jobs.len() < CORE_PARTIAL_CONCURRENCY {
                let Some(attempt) = queued.pop_front() else {
                    break;
                };
                active.insert(attempt);
                jobs.push(async move {
                    self.tally.decryption(attempt, false).await;
                    attempt
                });
            }
        }
        while jobs.next().await.is_some() {}
    }

    /// One pass over every current attempt that is not in a terminal state (module docs); returns
    /// how many transitions it applied.
    pub async fn tick(&self) -> Result<usize, ApiError> {
        let (deadlines, starting, dkg) = tokio::join!(
            self.tick_pass(false),
            self.tick_pass(true),
            self.tick_dkg_deadlines()
        );
        // A single tick advances each attempt by at most one Finishing stage.
        self.tick_finishing(FinishingWork::Result).await?;
        self.tick_finishing(FinishingWork::CorePartial).await?;
        self.tick_finishing(FinishingWork::Tally).await?;
        Ok(deadlines? + starting? + dkg?)
    }

    async fn tick_finishing(&self, work: FinishingWork) -> Result<(), ApiError> {
        for attempt in self.finishing_attempts(work).await? {
            match work {
                FinishingWork::Tally => self.tally.finishing(attempt).await,
                FinishingWork::CorePartial => self.tally.decryption(attempt, false).await,
                FinishingWork::Result => self.tally.decryption(attempt, true).await,
            }
        }
        Ok(())
    }

    async fn finishing_attempts(&self, work: FinishingWork) -> Result<Vec<AttemptId>, ApiError> {
        let tally_posted = !matches!(work, FinishingWork::Tally);
        // The signed board admits Core first, so any posted partial moves work to the result pass.
        // These are scheduling hints. The hook rechecks the signed state for its own pass.
        let core_posted = matches!(work, FinishingWork::Result);
        let attempts: Vec<Uuid> = sqlx::query_scalar(
            "SELECT a.id FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id
             WHERE a.state = 'finishing' AND e.target = 'none'
               AND EXISTS (SELECT 1 FROM board_entry b WHERE b.attempt_id = a.id
                           AND b.seq = 0 AND b.kind = 'configuration')
               AND EXISTS (SELECT 1 FROM board_entry b WHERE b.attempt_id = a.id
                           AND b.kind = 'cipher_tally') = $1
               AND EXISTS (SELECT 1 FROM board_entry b WHERE b.attempt_id = a.id
                           AND b.kind = 'partial_decryption') = $2
             ORDER BY a.id",
        )
        .bind(tally_posted)
        .bind(core_posted)
        .fetch_all(&self.db)
        .await
        .map_err(ApiError::internal)?;
        attempts
            .into_iter()
            .map(|id| AttemptId::try_from(id).map_err(ApiError::internal))
            .collect()
    }

    async fn tick_dkg_deadlines(&self) -> Result<usize, ApiError> {
        let candidates: Vec<Uuid> = sqlx::query_scalar(
            "SELECT a.id FROM election e
             JOIN election_attempt a ON a.id = e.current_attempt_id
             JOIN dkg_session d ON d.attempt_id = a.id
             WHERE a.state = 'starting' AND d.status = 'open'
               AND d.round_deadline < to_timestamp($1::bigint) ORDER BY a.id",
        )
        .bind((self.clock)())
        .fetch_all(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let mut checks = stream::iter(candidates)
            .map(|id| async move {
                let attempt = AttemptId::try_from(id).map_err(ApiError::internal)?;
                self.lifecycle.expire_dkg_round(attempt).await
            })
            .buffer_unordered(8);
        let mut changed = 0;
        while let Some(result) = checks.next().await {
            match result {
                Ok(applied) => changed += usize::from(applied),
                Err(error) => tracing::warn!(%error, "could not check a DKG round deadline"),
            }
        }
        Ok(changed)
    }

    async fn tick_pass(&self, starting: bool) -> Result<usize, ApiError> {
        if !starting {
            self.lifecycle.retire_terminal_cache().await?;
        }
        let now = (self.clock)();
        let due: Vec<Due> = sqlx::query_as(
            "SELECT a.id, a.state::text AS state,
                    EXISTS (SELECT 1 FROM board_entry b
                             WHERE b.attempt_id = a.id AND b.seq = 0 AND b.kind = 'configuration')
                        AS has_db_board,
                    a.state = 'finishing' AND EXISTS (SELECT 1 FROM board_entry b
                             WHERE b.attempt_id = a.id AND b.kind = 'result') AS has_board_result,
                    EXTRACT(EPOCH FROM e.start_at)::bigint AS start_at,
                    EXTRACT(EPOCH FROM e.end_at)::bigint AS end_at,
                    e.threshold, e.attestations_required, e.min_counted, e.verification_window_secs,
                    e.attestation_window_secs, e.decryption_window_secs, e.result_window_secs
             FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id
             WHERE a.state IN ('ready', 'starting', 'in_progress', 'stopped', 'finishing')
               AND (a.state IN ('ready', 'starting')) = $1 ORDER BY a.id",
        )
        .bind(starting)
        .fetch_all(&self.db)
        .await
        .map_err(ApiError::internal)?;

        if starting {
            let mut applied = 0;
            let mut reconciled = stream::iter(due)
                .map(|d| async move {
                    if d.state == "ready" {
                        // Starting initializes the board and can immediately enter DKG.
                        // Run it on this pass so a first-round wait cannot hold up voting deadlines.
                        return if now >= d.start_at {
                            self.apply(d.id, Edge::Start).await
                        } else {
                            Ok(false)
                        };
                    }
                    let id = AttemptId::try_from(d.id).map_err(ApiError::internal)?;
                    self.lifecycle.reconcile(id).await
                })
                .buffer_unordered(STARTING_CONCURRENCY);
            while let Some(result) = reconciled.next().await {
                match result {
                    Ok(changed) => applied += usize::from(changed),
                    Err(error) => tracing::warn!(%error, "could not reconcile a starting attempt"),
                }
            }
            return Ok(applied);
        }

        let mut applied = 0;
        for d in due {
            let edge = match d.state.as_str() {
                "in_progress" => (now > d.end_at).then_some(Edge::Close),
                "stopped" => self.stopped(&d, now).await?,
                "finishing" if d.has_db_board && d.has_board_result => {
                    let id = AttemptId::try_from(d.id).map_err(ApiError::internal)?;
                    applied += usize::from(self.lifecycle.reconcile(id).await?);
                    None
                }
                "finishing" => self.finishing(&d, now).await?.map(fail),
                _ => None,
            };
            if let Some(edge) = edge {
                let notify = !d.has_db_board && matches!(edge, Edge::Finish);
                if self.apply(d.id, edge).await? {
                    applied += 1;
                    if notify {
                        self.tally
                            .finishing(AttemptId::try_from(d.id).map_err(ApiError::internal)?)
                            .await;
                    }
                }
            }
        }
        Ok(applied)
    }

    /// `finishing` once no ballot is pending, else `verification_timeout` after the verification
    /// window ([BS-19]).
    async fn stopped(&self, d: &Due, now: i64) -> Result<Option<Edge>, ApiError> {
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM ballot WHERE attempt_id = $1 AND status = 'on_chain')",
        )
        .bind(d.id)
        .fetch_one(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let deadline = d.end_at + i64::from(d.verification_window_secs);
        Ok(match pending {
            false => Some(Edge::Finish),
            true if now > deadline => Some(fail(VERIFICATION_TIMEOUT)),
            true => None,
        })
    }

    /// The failure reason of a missed Finishing deadline, if any (module docs).
    async fn finishing(&self, d: &Due, now: i64) -> Result<Option<&'static str>, ApiError> {
        if d.has_db_board {
            return Ok(DbBoard::scheduled_tally_failure(&self.db, d.id, now).await?);
        }
        let tally: Option<(Vec<u8>, i64, i32)> = sqlx::query_as(
            "SELECT cipher_tally_hash, ceil(EXTRACT(EPOCH FROM computed_at))::bigint, counted_count
             FROM tally WHERE attempt_id = $1",
        )
        .bind(d.id)
        .fetch_optional(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let Some((tally_hash, posted, counted)) = tally else {
            return Ok(None);
        };

        let attestation_deadline = posted + i64::from(d.attestation_window_secs);
        if counted < d.min_counted {
            return Ok((now > attestation_deadline).then_some(ATTESTATION_TIMEOUT));
        }
        let opened: Option<i64> = sqlx::query_scalar(
            "SELECT ceil(EXTRACT(EPOCH FROM created_at))::bigint FROM tally_attestation
             WHERE attempt_id = $1 AND subject = 'tally' AND attested_hash = $2
             ORDER BY created_at OFFSET $3 LIMIT 1",
        )
        .bind(d.id)
        .bind(&tally_hash)
        .bind(i64::from(d.attestations_required) - 1)
        .fetch_optional(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let opened = match opened {
            Some(at) if at <= attestation_deadline => at,
            _ => return Ok((now > attestation_deadline).then_some(ATTESTATION_TIMEOUT)),
        };

        let decryption_deadline = opened + i64::from(d.decryption_window_secs);
        if now <= decryption_deadline {
            return Ok(None);
        }
        let partials: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM partial_decryption
             WHERE attempt_id = $1 AND created_at <= to_timestamp($2)",
        )
        .bind(d.id)
        .bind(decryption_deadline as f64)
        .fetch_one(&self.db)
        .await
        .map_err(ApiError::internal)?;
        if partials < i64::from(d.threshold) {
            return Ok(Some(THRESHOLD_NOT_REACHED));
        }

        let result_deadline = decryption_deadline + i64::from(d.result_window_secs);
        if now <= result_deadline {
            return Ok(None);
        }
        // [SM-23]: an attested result blocks the failure even before the `result` row exists.
        let attested: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM tally_attestation
                            WHERE attempt_id = $1 AND subject = 'result'
                              AND created_at <= to_timestamp($2)
                            GROUP BY attested_hash HAVING count(*) >= $3)",
        )
        .bind(d.id)
        .bind(result_deadline as f64)
        .bind(i64::from(d.attestations_required))
        .fetch_one(&self.db)
        .await
        .map_err(ApiError::internal)?;
        Ok((!attested).then_some(INVALID_PARTIALS))
    }

    /// Runs `edge` on `attempt`; returns whether it was applied. A refusal is not an error: a
    /// held-back start is logged ([EL-17]), a lost race at debug level.
    async fn apply(&self, attempt: Uuid, edge: Edge) -> Result<bool, ApiError> {
        let id = AttemptId::try_from(attempt).map_err(ApiError::internal)?;
        let start = matches!(edge, Edge::Start);
        match self.lifecycle.run(id, edge, Actor::Scheduler).await {
            Ok(t) => {
                tracing::info!(%attempt, state = %t.state, "scheduled transition");
                self.held.lock().unwrap().remove(&attempt);
                Ok(true)
            }
            Err(ApiError::Refused { code, message }) if start && code != "not_ready" => {
                // [EL-17]: the message gives counts only, never an external ID.
                let mut held = self.held.lock().unwrap();
                if held.get(&attempt) != Some(&message) {
                    tracing::warn!(%attempt, code, %message, "scheduled start held back");
                    held.insert(attempt, message);
                }
                Ok(false)
            }
            Err(ApiError::Refused { code, .. }) => {
                tracing::debug!(%attempt, code, "scheduled transition no longer applies");
                Ok(false)
            }
            Err(e) => {
                tracing::warn!(%attempt, error = %e, "scheduled transition failed");
                Ok(false)
            }
        }
    }
}

fn fail(reason: &str) -> Edge {
    Edge::Fail {
        reason: reason.into(),
    }
}
