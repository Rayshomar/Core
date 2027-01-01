//! The attempt state machine (`src/Design.md` §5, overview §8, BA-15): one engine that runs every
//! transition of an attempt, on the Interface's requests (start, stop, cancel) and for the DKG and
//! the scheduler (unlock, abort, close at the end time, Finishing, fail).
//!
//! A transition checks the attempt's state and its guard, runs its board operation, changes
//! `election_attempt.state` and appends a `state_transition` row.
//!
//! **Proposed** (#37, the owner confirms in the issue MR):
//! - **Atomicity: board first, then the DB.** A transition holds the attempt row `FOR NO KEY
//!   UPDATE` from its first read to its commit, so concurrent transitions of one attempt (and
//!   registrations, which hold it `FOR SHARE`) serialize and the later one sees the new state: a
//!   409. Not `FOR UPDATE`: the board's own append inserts a `board_entry` row that references the
//!   attempt and so takes `FOR KEY SHARE` on it. The board operation runs after the guard and
//!   before the DB writes; a refused one rolls the transaction back, so nothing is written. If the
//!   commit fails after the board operation, the board is ahead of the DB until the
//!   reconciliation below.
//! - **Connections:** a transition holds its transaction's connection while a [`DbBoard`] takes a
//!   second one from the same pool. Transitions, reconciliation and DKG custody share at most
//!   [`TRANSITIONS`] turns, half the pool. DKG finalization releases its turn before remote
//!   artifact I/O, then reacquires it to check and commit the signed board state. Work waiting
//!   for a turn holds no connection.
//!   Other work blocked on a locked attempt (such as a registration racing a start) still
//!   holds a connection while it waits.
//! - **Reconciliation** before every transition and at start-up ([`Lifecycle::reconcile_at_startup`]):
//!   when the board's phase is past the attempt's state (`Locked` starting, `Open` in_progress,
//!   `Closed` stopped, `Tallying` finishing, and the terminal phases), the attempt takes the
//!   phase's state, with a `state_transition` row by actor `core` and reason `reconciled`. A board
//!   before `initialize` says nothing, and the DB never moves back (P2: the board is the source
//!   of truth). At start-up this initializes missing boards; the scheduler resumes DKG later.
//! - **Audit:** actor `interface` with the request's ID (the `x-request-id` of the request logs),
//!   `scheduler` or `core`; `reason` is `requested` for a cancel and the failure reason for
//!   `failed`, which `election_attempt.failure_reason` holds too (`dkg_aborted` for an abort).
//! - **Refusals** are 409s with a code: `not_ready` (start), `not_in_progress` (stop, close),
//!   `cancel_not_allowed` (cancel from `stopped` on, BA-15 point 4), `not_starting` (unlock,
//!   abort), `not_stopped` (Finishing), `fail_not_allowed` (fail before `stopped` or after a
//!   terminal state), and the start guard's `authorities_missing` and `threshold_above_parties`.
//!   Messages carry states and counts, never an external ID.
//! - **The Starting step** (overview §8.3 steps 2–3): the start freezes the participants in its
//!   own transaction, after the guard ([`crate::registry::freeze`]: the tree, the proofs, the leaf
//!   list and *W*), so a refused freeze writes nothing. The board's `initialize` comes after the
//!   commit, under the attempt's lock again, with the configuration read back from the frozen
//!   attempt ([`crate::elections::configuration`], [DF-15]); then the start calls the
//!   configured [`DkgHook`] to open the ceremony. The start commits the freeze first so a board
//!   only records a durable tree. With no coordinator the attempt waits in `starting`.
//! - **Resumed `initialize`:** an attempt in `starting` whose board is still uninitialized (the
//!   start's `initialize` failed, or Core-API stopped in between) is initialized from the DB at
//!   start-up and by the next transition that leaves `starting`, before its own board operation.
//!   The scheduler resumes DKG independently after start-up ([KG-12]). The start answers its new
//!   state even when its `initialize` failed; the failure is logged.

use std::fmt;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use protocol::board::{BallotInputs, BallotSubmission};
use protocol::encoding::BlobRef;
use protocol::ids::AttemptId;
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use tokio::sync::{Semaphore, SemaphorePermit};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::bulletin::{BoardResult, BulletinBoard, DbBoard, Phase, Receipt};
use crate::clock::{Clock, system_clock};
use crate::dkg::Custody;
use crate::elections::configuration;
use crate::elections::guards::INSECURE_DEV;
use crate::error::ApiError;
use crate::registry::freeze::freeze;
use crate::secrets::{BoxFuture, OperatorSigner};
use crate::storage::MAX_CONNECTIONS;

/// How many lifecycle and custody transactions of the process run at once. Each takes up to
/// two pool connections.
pub const TRANSITIONS: usize = MAX_CONNECTIONS as usize / 2;

static RUNNING: Semaphore = Semaphore::const_new(TRANSITIONS);

/// A turn to lock an attempt, taken before acquiring a pool connection.
pub(crate) async fn turn() -> Result<SemaphorePermit<'static>, ApiError> {
    RUNNING.acquire().await.map_err(ApiError::internal)
}

/// The state of an attempt (`attempt_state`, overview §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// Configuration and registration.
    Ready,
    /// Freeze, deployment and DKG.
    Starting,
    /// Voting.
    InProgress,
    /// Voting ended; pending ballots are verified.
    Stopped,
    /// Tally, attestations and decryption.
    Finishing,
    /// The result is on the board (terminal).
    Finished,
    /// Cancelled (terminal).
    Cancelled,
    /// Failed (terminal).
    Failed,
}

impl AttemptState {
    const ALL: [Self; 8] = [
        Self::Ready,
        Self::Starting,
        Self::InProgress,
        Self::Stopped,
        Self::Finishing,
        Self::Finished,
        Self::Cancelled,
        Self::Failed,
    ];

    /// The `attempt_state` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Starting => "starting",
            Self::InProgress => "in_progress",
            Self::Stopped => "stopped",
            Self::Finishing => "finishing",
            Self::Finished => "finished",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self, ApiError> {
        Self::ALL
            .into_iter()
            .find(|state| state.as_str() == s)
            .ok_or_else(|| ApiError::internal(std::io::Error::other("unknown attempt state")))
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Finished | Self::Cancelled | Self::Failed)
    }

    /// The position in the life cycle; the terminal states share the last one.
    fn rank(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Starting => 1,
            Self::InProgress => 2,
            Self::Stopped => 3,
            Self::Finishing => 4,
            Self::Finished | Self::Cancelled | Self::Failed => 5,
        }
    }

    /// The state a board phase stands for (`contracts/Design.md` §2.2); none before `initialize`.
    pub(crate) fn of_phase(phase: Phase) -> Option<Self> {
        match phase {
            Phase::Uninitialized => None,
            Phase::Locked => Some(Self::Starting),
            Phase::Open => Some(Self::InProgress),
            Phase::Closed => Some(Self::Stopped),
            Phase::Tallying => Some(Self::Finishing),
            Phase::Finished => Some(Self::Finished),
            Phase::Cancelled => Some(Self::Cancelled),
            Phase::Failed => Some(Self::Failed),
        }
    }
}

impl fmt::Display for AttemptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A transition of an attempt and its board operation.
#[derive(Clone, Debug)]
pub enum Edge {
    /// `ready → starting` on the Interface's request, once the start guard passes ([SM-25]).
    Start,
    /// `in_progress → stopped` before the end time, on the Interface's request (board `stop`).
    Stop,
    /// `ready`, `starting` or `in_progress → cancelled` (BA-15 point 4); board `cancel` once the
    /// board is initialized.
    Cancel,
    /// `starting → in_progress` for boards without a managed DKG. Managed attempts use their
    /// coordinator to check public outputs and custody before committing unlock.
    Unlock,
    /// `starting → failed` when the DKG cannot complete: board `abort` with reason `dkg_aborted`
    /// and the blame output.
    Abort {
        /// The blame output.
        blame: BlobRef,
    },
    /// `in_progress → stopped` at the end time (board `close`).
    Close,
    /// `stopped → finishing`; no board operation until the tally (#42).
    Finish,
    /// `stopped` or `finishing → failed` (board `fail`), for the conditions of BA-16 and BA-23.
    Fail {
        /// The failure reason, e.g. `verification_timeout`.
        reason: String,
    },
}

/// The reason of an abort.
pub const DKG_ABORTED: &str = "dkg_aborted";

impl Edge {
    /// The states it leaves from, the state it enters and the code of its refusal.
    fn rule(&self) -> (&'static [AttemptState], AttemptState, &'static str) {
        use AttemptState as S;
        match self {
            Self::Start => (&[S::Ready], S::Starting, "not_ready"),
            Self::Stop | Self::Close => (&[S::InProgress], S::Stopped, "not_in_progress"),
            Self::Cancel => (
                &[S::Ready, S::Starting, S::InProgress],
                S::Cancelled,
                "cancel_not_allowed",
            ),
            Self::Unlock => (&[S::Starting], S::InProgress, "not_starting"),
            Self::Abort { .. } => (&[S::Starting], S::Failed, "not_starting"),
            Self::Finish => (&[S::Stopped], S::Finishing, "not_stopped"),
            Self::Fail { .. } => (&[S::Stopped, S::Finishing], S::Failed, "fail_not_allowed"),
        }
    }

    /// The audit reason.
    fn reason(&self) -> Option<&str> {
        match self {
            Self::Cancel => Some("requested"),
            Self::Abort { .. } => Some(DKG_ABORTED),
            Self::Fail { reason } => Some(reason),
            _ => None,
        }
    }

    /// Runs the board operation of the edge; `phase` is the board's phase before it.
    async fn on_board(&self, board: &dyn BulletinBoard, phase: Phase) -> BoardResult<()> {
        match self {
            // The start's `initialize` comes after its commit (module docs).
            Self::Start | Self::Finish => return Ok(()),
            // Cancelled in `ready`, or in `starting` before `initialize`: no board yet.
            Self::Cancel if phase == Phase::Uninitialized => return Ok(()),
            Self::Cancel => board.cancel().await,
            Self::Stop => board.stop().await,
            Self::Close => board.close().await,
            Self::Unlock => board.unlock().await,
            Self::Abort { blame } => board.abort(DKG_ABORTED.into(), blame.clone()).await,
            Self::Fail { reason } => board.fail(reason.clone()).await,
        }
        .map(drop)
    }
}

/// Who asks for a transition (`state_transition.actor`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// The Interface, through the Main API.
    Interface {
        /// The request's ID, as the request logs carry it.
        request_id: Uuid,
    },
    /// The scheduler, on a deadline.
    Scheduler,
    /// Core-API itself: the DKG, or a reconciliation with the board.
    Core,
}

impl Actor {
    fn name(self) -> &'static str {
        match self {
            Self::Interface { .. } => "interface",
            Self::Scheduler => "scheduler",
            Self::Core => "core",
        }
    }

    fn request_id(self) -> Option<String> {
        match self {
            Self::Interface { request_id } => Some(request_id.to_string()),
            _ => None,
        }
    }
}

/// What a transition answers: the attempt's number and its new state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct Transitioned {
    /// The attempt's number.
    pub attempt_no: i32,
    /// The attempt's state after the transition.
    pub state: AttemptState,
}

/// Starts and resumes a ceremony on the initialized board.
pub trait DkgHook: Send + Sync + fmt::Debug {
    /// The selected backend ID to freeze before creating the signed configuration.
    fn backend_id(&self) -> Option<&str> {
        None
    }

    /// Public encryption inputs from the signed publication [DF-05].
    fn ballot_inputs(&self, _: AttemptId) -> BoxFuture<'_, Result<BallotInputs, ApiError>> {
        Box::pin(async {
            Err(ApiError::ServiceUnavailable(
                "ballot inputs are unavailable".into(),
            ))
        })
    }

    /// Admits a signed voter submission using the coordinator's published key material.
    fn submit_no_chain_ballot(
        self: Arc<Self>,
        _: AttemptId,
        _: BallotSubmission,
    ) -> BoxFuture<'static, Result<Receipt, ApiError>> {
        Box::pin(async {
            Err(ApiError::ServiceUnavailable(
                "ballot intake is unavailable".into(),
            ))
        })
    }

    /// The attempt is in `starting` and its board initialized; called again for an attempt whose
    /// `initialize` was resumed.
    fn started(&self, attempt: AttemptId) -> BoxFuture<'_, ()>;

    /// Resumes an initialized Starting attempt. Returns whether the ceremony changed its phase.
    fn reconcile_starting(&self, _: AttemptId) -> BoxFuture<'_, Result<bool, ApiError>> {
        Box::pin(async { Ok(false) })
    }

    /// Releases worker material after a terminal state is durably recorded ([DF-23], T4).
    fn terminal(&self, _: AttemptId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Retires cached worker material for terminal attempts whose post-commit callback was
    /// interrupted before it ran ([DF-23]).
    fn retire_terminal(&self) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }

    /// Checks an overdue signed DKG round without waiting on artifact workers ([KG-12]).
    fn expire_round(&self, _: AttemptId) -> BoxFuture<'_, Result<bool, ApiError>> {
        Box::pin(async { Ok(false) })
    }
}

/// The hook for a lifecycle without a configured coordinator.
#[derive(Debug)]
pub struct NoDkg;

impl DkgHook for NoDkg {
    fn started(&self, _: AttemptId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The board of an attempt.
pub type Boards = Arc<dyn Fn(AttemptId) -> Arc<dyn BulletinBoard> + Send + Sync>;

/// The transition engine.
#[derive(Clone)]
pub struct Lifecycle {
    wasm: Option<Arc<crate::wasm::Registry>>,
    db: PgPool,
    boards: Boards,
    dkg: Arc<dyn DkgHook>,
    /// Core-API's operator, `coreOperator` and party *n* of the configuration.
    operator: Address,
    /// The `core_instance_id` of `electionRef` ([DF-17]).
    core_instance_id: B256,
}

/// The fields of the locked attempt a transition reads.
struct Locked {
    state: AttemptState,
    attempt_no: i32,
    election: Uuid,
    threshold: i16,
    attestations_required: i16,
    managed_dkg: bool,
}

impl Lifecycle {
    /// The engine over `db`, with each attempt's board from `boards`, the DKG `dkg`, Core-API's
    /// `operator` and its `core_instance_id`.
    pub fn new(
        db: PgPool,
        boards: Boards,
        dkg: Arc<dyn DkgHook>,
        operator: Address,
        core_instance_id: B256,
    ) -> Self {
        Self {
            wasm: None,
            db,
            boards,
            dkg,
            operator,
            core_instance_id,
        }
    }

    /// The engine of no-chain attempts: each attempt's [`DbBoard`], signed by `signer`, and
    /// [`NoDkg`].
    pub fn no_chain(db: PgPool, signer: Arc<dyn OperatorSigner>, core_instance_id: B256) -> Self {
        Self::no_chain_with_clock(db, signer, core_instance_id, system_clock())
    }

    /// The no-chain engine with the given clock for every board append.
    pub fn no_chain_with_clock(
        db: PgPool,
        signer: Arc<dyn OperatorSigner>,
        core_instance_id: B256,
        clock: Clock,
    ) -> Self {
        Self::no_chain_with_dkg(db, signer, core_instance_id, clock, Arc::new(NoDkg))
    }

    /// The no-chain engine with a shared coordinator for the HTTP and scheduler entry points.
    pub fn no_chain_with_dkg(
        db: PgPool,
        signer: Arc<dyn OperatorSigner>,
        core_instance_id: B256,
        clock: Clock,
        dkg: Arc<dyn DkgHook>,
    ) -> Self {
        let pool = db.clone();
        let operator = signer.address();
        let boards: Boards = Arc::new(move |attempt| {
            Arc::new(DbBoard::with_clock(
                pool.clone(),
                signer.clone(),
                attempt,
                clock.clone(),
            ))
        });
        Self::new(db, boards, dkg, operator, core_instance_id)
    }

    /// Use the startup-verified release at Starting and on recovery [SM-11].
    pub fn with_wasm(mut self, registry: Option<Arc<crate::wasm::Registry>>) -> Self {
        self.wasm = registry;
        self
    }

    /// The one-verifier exception requires the selected development backend ([TD-02], [SM-19]).
    pub fn allows_single_attestation(&self) -> bool {
        self.uses_development_backend()
    }

    pub(crate) fn uses_development_backend(&self) -> bool {
        INSECURE_DEV && self.dkg.backend_id() == Some(dkg::INSECURE_DEV_BACKEND_ID)
    }

    pub(crate) fn ballot_board(&self, attempt: AttemptId) -> Arc<dyn BulletinBoard> {
        (self.boards)(attempt)
    }

    pub(crate) async fn ballot_inputs(&self, attempt: AttemptId) -> Result<BallotInputs, ApiError> {
        self.dkg.ballot_inputs(attempt).await
    }

    pub(crate) async fn submit_no_chain_ballot(
        &self,
        attempt: AttemptId,
        ballot: BallotSubmission,
    ) -> Result<Receipt, ApiError> {
        self.dkg
            .clone()
            .submit_no_chain_ballot(attempt, ballot)
            .await
    }

    /// Runs `edge` on `attempt` for `actor` (module docs): 404 for no such attempt, a 409 with
    /// the edge's code from any other state, the board's refusal as it maps to an [`ApiError`].
    pub async fn run(
        &self,
        attempt: AttemptId,
        edge: Edge,
        actor: Actor,
    ) -> Result<Transitioned, ApiError> {
        let id = Uuid::from(attempt);
        let turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        let locked = lock(&mut tx, id).await?;
        let board = (self.boards)(attempt);
        let phase = board.phase().await?;
        let state = reconcile(&mut tx, id, locked.state, phase).await?;

        let (from, to, code) = edge.rule();
        if !from.contains(&state) {
            // A refused edge still commits terminal reconciliation and its secret cleanup.
            if state.is_terminal() {
                if state != locked.state {
                    tx.commit().await.map_err(ApiError::internal)?;
                }
                drop(turn);
                self.dkg.terminal(attempt).await;
            }
            return Err(ApiError::Refused {
                code,
                message: format!("the attempt is in {state}"),
            });
        }
        if matches!(edge, Edge::Unlock) && locked.managed_dkg {
            return Err(ApiError::Conflict(
                "the managed DKG coordinator unlocks this attempt".into(),
            ));
        }
        let phase = self.resume(&mut tx, id, state, phase, &*board).await?;
        if let Edge::Start = edge {
            if locked.attestations_required == 1 && !self.allows_single_attestation() {
                return Err(ApiError::Refused {
                    code: "dkg_backend_required",
                    message: "one required attestation requires the insecure-dev DKG backend"
                        .into(),
                });
            }
            start_guard(&mut tx, locked.election, locked.threshold).await?;
            freeze(&mut tx, id).await?;
            if let Some(registry) = &self.wasm {
                let pins = registry
                    .pins(self.dkg.backend_id())
                    .map_err(ApiError::internal)?;
                sqlx::query("UPDATE election_attempt SET wasm_pins = $2 WHERE id = $1")
                    .bind(id)
                    .bind(pins)
                    .execute(&mut *tx)
                    .await
                    .map_err(ApiError::internal)?;
            }
            if let Some(backend) = self.dkg.backend_id() {
                configuration::freeze_dkg(&mut tx, id, backend).await?;
            }
        }
        edge.on_board(&*board, phase).await?;
        let failure = edge.reason().filter(|_| to == AttemptState::Failed);
        record(&mut tx, id, state, to, actor, edge.reason(), failure).await?;
        tx.commit().await.map_err(ApiError::internal)?;
        // `reconcile` takes its own turn.
        drop(turn);

        if to.is_terminal() {
            self.dkg.terminal(attempt).await;
        }

        if let Edge::Start = edge {
            // `initialize`, then the DKG hook; resumed later if it fails (module docs).
            if let Err(e) = self.reconcile(attempt).await {
                tracing::warn!(%id, error = %e, "initialize after the start failed; it is resumed later");
            }
        }
        Ok(Transitioned {
            attempt_no: locked.attempt_no,
            state: to,
        })
    }

    /// Brings `attempt`'s state up to its board's phase, and initializes the board of an attempt
    /// in `starting` that is still uninitialized, then calls the [`DkgHook`] (module docs);
    /// returns whether it changed the attempt or its board.
    pub async fn reconcile(&self, attempt: AttemptId) -> Result<bool, ApiError> {
        self.reconcile_attempt(attempt, true).await
    }

    /// A short periodic cleanup independent of Starting ceremony work ([DF-23]).
    pub async fn retire_terminal_cache(&self) -> Result<(), ApiError> {
        self.dkg.retire_terminal().await
    }

    /// Checks a candidate round deadline on the signed board independently of DKG I/O.
    pub async fn expire_dkg_round(&self, attempt: AttemptId) -> Result<bool, ApiError> {
        self.dkg.expire_round(attempt).await
    }

    async fn reconcile_attempt(
        &self,
        attempt: AttemptId,
        resume_dkg: bool,
    ) -> Result<bool, ApiError> {
        let id = Uuid::from(attempt);
        let turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        let locked = lock(&mut tx, id).await?;
        let board = (self.boards)(attempt);
        let phase = board.phase().await?;
        let state = reconcile(&mut tx, id, locked.state, phase).await?;
        let initialized = self.resume(&mut tx, id, state, phase, &*board).await? != phase;
        tx.commit().await.map_err(ApiError::internal)?;
        drop(turn);
        if state.is_terminal() {
            self.dkg.terminal(attempt).await;
        }
        if !resume_dkg {
            return Ok(state != locked.state || initialized);
        }
        if initialized {
            self.dkg.started(attempt).await;
        } else if state == AttemptState::Starting && phase == Phase::Locked {
            return match self.dkg.reconcile_starting(attempt).await {
                Ok(changed) => Ok(changed || state != locked.state),
                Err(error) => {
                    tracing::warn!(%attempt, %error, "could not reconcile the DKG");
                    Ok(state != locked.state)
                }
            };
        }
        Ok(state != locked.state || initialized)
    }

    /// Initializes the board of an attempt in `starting` whose board is still uninitialized, with
    /// the configuration of the frozen attempt ([DF-15]); returns the board's phase after it.
    async fn resume(
        &self,
        tx: &mut PgConnection,
        attempt: Uuid,
        state: AttemptState,
        phase: Phase,
        board: &dyn BulletinBoard,
    ) -> Result<Phase, ApiError> {
        if state != AttemptState::Starting || phase != Phase::Uninitialized {
            return Ok(phase);
        }
        let (config, parties, t, eligibility) = configuration::read(
            tx,
            attempt,
            self.operator,
            self.core_instance_id,
            self.wasm.as_deref(),
        )
        .await?;
        board.initialize(config, parties, t, eligibility).await?;
        Ok(Phase::Locked)
    }

    /// [`Lifecycle::reconcile`] for every attempt that is not in a terminal state.
    pub async fn reconcile_all(&self) -> Result<usize, ApiError> {
        self.reconcile_attempts(true).await
    }

    /// Reconciles board phases and initializes missing boards at startup; the scheduler
    /// resumes the ceremonies independently of voting deadlines ([KG-12], [DF-06], BA-16).
    pub async fn reconcile_at_startup(&self) -> Result<usize, ApiError> {
        self.reconcile_attempts(false).await
    }

    async fn reconcile_attempts(&self, resume_dkg: bool) -> Result<usize, ApiError> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM election_attempt
             WHERE state NOT IN ('finished', 'cancelled', 'failed') ORDER BY id",
        )
        .fetch_all(&self.db)
        .await
        .map_err(ApiError::internal)?;
        let mut changed = 0;
        for id in ids {
            let attempt = AttemptId::try_from(id).map_err(ApiError::internal)?;
            changed += usize::from(self.reconcile_attempt(attempt, resume_dkg).await?);
        }
        Ok(changed)
    }
}

/// The current attempt of `election`; 404 for no such election.
pub async fn current_attempt(db: &PgPool, election: Uuid) -> Result<AttemptId, ApiError> {
    let id: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT current_attempt_id FROM election WHERE id = $1")
            .bind(election)
            .fetch_optional(db)
            .await
            .map_err(ApiError::internal)?;
    let id = id
        .flatten()
        .ok_or_else(|| ApiError::NotFound("no such election".into()))?;
    AttemptId::try_from(id).map_err(ApiError::internal)
}

/// Locks the attempt row until the commit (module docs); 404 for no such attempt.
async fn lock(tx: &mut PgConnection, attempt: Uuid) -> Result<Locked, ApiError> {
    let row: Option<(String, i32, Uuid, i16, i16, bool)> = sqlx::query_as(
        "SELECT a.state::text, a.attempt_no, e.id, e.threshold, e.attestations_required,
                a.backend_id IS NOT NULL
         FROM election_attempt a JOIN election e ON e.id = a.election_id
         WHERE a.id = $1 FOR NO KEY UPDATE OF a",
    )
    .bind(attempt)
    .fetch_optional(tx)
    .await
    .map_err(ApiError::internal)?;
    let (state, attempt_no, election, threshold, attestations_required, managed_dkg) =
        row.ok_or_else(|| ApiError::NotFound("no such attempt".into()))?;
    Ok(Locked {
        state: AttemptState::parse(&state)?,
        attempt_no,
        election,
        threshold,
        attestations_required,
        managed_dkg,
    })
}

/// Moves `state` up to what `phase` stands for, if the board is ahead (module docs).
async fn reconcile(
    tx: &mut PgConnection,
    attempt: Uuid,
    state: AttemptState,
    phase: Phase,
) -> Result<AttemptState, ApiError> {
    match AttemptState::of_phase(phase) {
        Some(on_board) if on_board.rank() > state.rank() => {
            tracing::warn!(%attempt, from = %state, to = %on_board, "attempt reconciled with its board");
            let reason = Some("reconciled");
            record(tx, attempt, state, on_board, Actor::Core, reason, None).await?;
            Ok(on_board)
        }
        _ => Ok(state),
    }
}

/// The start guard (BA-19): every configured authority has a credential, else a 409
/// `authorities_missing` with their number and never their external IDs ([SM-25]: Core-API never
/// leaves an authority out on its own; exclusion with the Interface's confirmation is #60), and
/// *t* is at most *n*, the authorities plus Core-API, else a 409 `threshold_above_parties`.
async fn start_guard(
    tx: &mut PgConnection,
    election: Uuid,
    threshold: i16,
) -> Result<(), ApiError> {
    let (authorities, missing): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE credential IS NULL) FROM participant
         WHERE election_id = $1 AND role = 'authority'",
    )
    .bind(election)
    .fetch_one(tx)
    .await
    .map_err(ApiError::internal)?;
    if missing > 0 {
        return Err(ApiError::Refused {
            code: "authorities_missing",
            message: format!("{missing} configured authorities have no credential"),
        });
    }
    let parties = authorities + 1;
    if i64::from(threshold) > parties {
        return Err(ApiError::Refused {
            code: "threshold_above_parties",
            message: format!(
                "t = {threshold} exceeds n = {parties}, the authorities plus Core-API"
            ),
        });
    }
    Ok(())
}

/// Writes the state and audit row. At termination, aborts any open DKG session and destroys
/// the attempt's secrets in the same commit ([KG-12], [SM-08], BA-15).
pub(crate) async fn record(
    tx: &mut PgConnection,
    attempt: Uuid,
    from: AttemptState,
    to: AttemptState,
    actor: Actor,
    reason: Option<&str>,
    failure: Option<&str>,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE election_attempt
         SET state = $2::text::attempt_state, failure_reason = coalesce($3, failure_reason),
             state_changed_at = now(), updated_at = now()
         WHERE id = $1",
    )
    .bind(attempt)
    .bind(to.as_str())
    .bind(failure)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    sqlx::query(
        "INSERT INTO state_transition (attempt_id, from_state, to_state, actor, reason, request_id)
         VALUES ($1, $2::text::attempt_state, $3::text::attempt_state, $4, $5, $6)",
    )
    .bind(attempt)
    .bind(from.as_str())
    .bind(to.as_str())
    .bind(actor.name())
    .bind(reason)
    .bind(actor.request_id())
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    if to.is_terminal() {
        sqlx::query(
            "UPDATE dkg_session SET status = 'aborted', round_deadline = NULL, updated_at = now()
             WHERE attempt_id = $1 AND status = 'open'",
        )
        .bind(attempt)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        Custody::shred(tx, attempt).await?;
    }
    Ok(())
}
