//! The Scheduler worker (`workers::scheduler`, `src/Design.md` §6): the start time ([EL-17]), the
//! end time, the verification window ([BS-19]) and the Finishing deadlines (BA-16, BA-23,
//! ADR-0067), each acted on only once passed ([SM-38]), and a repeated or concurrent tick applying
//! one transition. The ticks run on a settable clock and a recording `BulletinBoard` double; the
//! ballot, tally, attestation, partial and result rows are inserted directly in the double-based
//! scenarios. The lifecycle scenarios exercise the signed DB board and its mirrors. Needs
//! `DATABASE_URL` (a role that may `CREATE DATABASE`).

mod board_suite;
mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use axum::Router;
use futures_util::stream::{self, BoxStream};
use protocol::board::{
    Attestation, AttestationSubject, BallotStatus, BallotSubmission, BallotVerification,
    CipherTally, DkgMessage, Eligibility, PartialDecryption, PublishedKeys, Transition,
    TransitionAction, verify_log,
};
use protocol::encoding::{
    BlobRef, BoardEntryKind, CredentialKind, ElectionConfig, Party, ballot_metadata,
    no_chain_ballot_signature_hash,
};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf};
use rayshomar_core::bulletin::{
    ATTESTATION_TIMEOUT, BoardError, BoardEvent, BoardResult, BulletinBoard, Cursor, DbBoard,
    INVALID_PARTIALS, Phase, Receipt, Submitter, THRESHOLD_NOT_REACHED, VERIFICATION_TIMEOUT,
};
use rayshomar_core::elections::transitions::{Actor, AttemptState, Boards, Edge, Lifecycle, NoDkg};
use rayshomar_core::secrets::{BoxFuture, OperatorSigner};
use rayshomar_core::workers::scheduler::{Clock, NoTally, Scheduler, TallyHook, system_clock};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use board_suite::rules::{self, Cast};

// ---- the doubles ----

/// A board that only keeps a phase and records the operations it is asked for, `fail` with its
/// reason.
#[derive(Debug)]
struct Recorder {
    phase: Mutex<Phase>,
    calls: Mutex<Vec<String>>,
}

impl Recorder {
    fn new(phase: Phase) -> Arc<Self> {
        Arc::new(Self {
            phase: Mutex::new(phase),
            calls: Mutex::default(),
        })
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn op(&self, name: String, next: Phase) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(name);
            *self.phase.lock().unwrap() = next;
            Ok(Receipt {
                seq: 0,
                entry_hash: B256::ZERO,
                head_hash: B256::ZERO,
                signature: Bytes::new(),
            })
        })
    }
}

impl BulletinBoard for Recorder {
    fn chain_id(&self) -> U256 {
        U256::ZERO
    }

    fn address(&self) -> Address {
        Address::ZERO
    }

    fn phase(&self) -> BoxFuture<'_, BoardResult<Phase>> {
        Box::pin(async move { Ok(*self.phase.lock().unwrap()) })
    }

    fn initialize(
        &self,
        _: ElectionConfig,
        _: Vec<Party>,
        _: u8,
        _: Eligibility,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("initialize".into(), Phase::Locked)
    }

    fn post_dkg_message(&self, _: DkgMessage, _: Submitter) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn publish_keys(&self, _: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("unlock".into(), Phase::Open)
    }

    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("stop".into(), Phase::Closed)
    }

    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("close".into(), Phase::Closed)
    }

    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("cancel".into(), Phase::Cancelled)
    }

    fn abort(&self, _: String, _: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("abort".into(), Phase::Failed)
    }

    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op(format!("fail:{reason}"), Phase::Failed)
    }

    fn submit_ballot(&self, _: BallotSubmission) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn post_verification(&self, _: BallotVerification) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn post_tally(&self, _: CipherTally) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn attest(&self, _: Attestation, _: Bytes) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn post_partial(
        &self,
        _: PartialDecryption,
        _: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn post_partial_verification(&self, _: B256, _: bool) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn post_result(&self, _: Bytes) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn events(&self, _: Option<Cursor>) -> BoxStream<'_, BoardResult<(Cursor, BoardEvent)>> {
        Box::pin(stream::empty())
    }
}

/// A tally hook that records the attempts it is called for.
#[derive(Debug, Default)]
struct Tally(Mutex<Vec<AttemptId>>);

impl TallyHook for Tally {
    fn finishing(&self, attempt: AttemptId) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().push(attempt);
        Box::pin(async {})
    }
}

/// A scheduler on `board`, a clock the test sets, and a recording tally hook.
struct Setup {
    scheduler: Scheduler,
    board: Arc<Recorder>,
    now: Arc<AtomicI64>,
    tally: Arc<Tally>,
}

impl Setup {
    fn new(pool: &PgPool, phase: Phase) -> Self {
        let board = Recorder::new(phase);
        let now = Arc::new(AtomicI64::new(0));
        let tally = Arc::new(Tally::default());
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let scheduler = Scheduler::new(pool.clone(), engine(pool, &board), clock, tally.clone());
        Self {
            scheduler,
            board,
            now,
            tally,
        }
    }

    /// Ticks at `now`; returns the number of transitions applied.
    async fn tick_at(&self, now: i64) -> usize {
        self.now.store(now, Ordering::SeqCst);
        self.scheduler.tick().await.unwrap()
    }
}

fn engine(pool: &PgPool, board: &Arc<Recorder>) -> Lifecycle {
    let board = board.clone();
    let boards: Boards = Arc::new(move |_| board.clone() as Arc<dyn BulletinBoard>);
    let operator = Address::repeat_byte(0x0c);
    Lifecycle::new(pool.clone(), boards, Arc::new(NoDkg), operator, B256::ZERO)
}

// ---- the database ----

/// An attempt 1 in `state`, the current attempt of a fresh election (*t* = 2, *q* = 2, every
/// window 3600 seconds) with one registered authority; returns the attempt.
async fn attempt_in(pool: &PgPool, state: &str) -> AttemptId {
    let attempt = common::attempt(pool).await;
    let election = election_of(pool, attempt).await;
    sqlx::query("UPDATE election SET current_attempt_id = $2 WHERE id = $1")
        .bind(election)
        .bind(attempt)
        .execute(pool)
        .await
        .unwrap();
    common::try_participant(pool, election, "a1", "authority", Some(("p256", &[7; 64])))
        .await
        .unwrap();
    set_state(pool, attempt, state).await;
    AttemptId::try_from(attempt).unwrap()
}

async fn election_of(pool: &PgPool, attempt: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT election_id FROM election_attempt WHERE id = $1")
        .bind(attempt)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn set_state(pool: &PgPool, attempt: Uuid, state: &str) {
    sqlx::query("UPDATE election_attempt SET state = $2::text::attempt_state WHERE id = $1")
        .bind(attempt)
        .bind(state)
        .execute(pool)
        .await
        .unwrap();
}

/// The election's `start_at` and `end_at`, Unix seconds.
async fn times(pool: &PgPool, attempt: AttemptId) -> (i64, i64) {
    sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM e.start_at)::bigint, EXTRACT(EPOCH FROM e.end_at)::bigint
         FROM election e JOIN election_attempt a ON a.election_id = e.id WHERE a.id = $1",
    )
    .bind(Uuid::from(attempt))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The attempt's state and failure reason.
async fn outcome(pool: &PgPool, attempt: AttemptId) -> (String, Option<String>) {
    sqlx::query_as("SELECT state::text, failure_reason FROM election_attempt WHERE id = $1")
        .bind(Uuid::from(attempt))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// One `state_transition` row: from, to, actor and reason.
type Row = (String, String, String, Option<String>);

async fn rows(pool: &PgPool, attempt: AttemptId) -> Vec<Row> {
    sqlx::query_as(
        "SELECT from_state::text, to_state::text, actor, reason
         FROM state_transition WHERE attempt_id = $1 ORDER BY id",
    )
    .bind(Uuid::from(attempt))
    .fetch_all(pool)
    .await
    .unwrap()
}

fn row(from: &str, to: &str, reason: Option<&str>) -> Row {
    (
        from.into(),
        to.into(),
        "scheduler".into(),
        reason.map(Into::into),
    )
}

async fn ballot(pool: &PgPool, attempt: AttemptId, status: &str) {
    sqlx::query(
        "INSERT INTO ballot (id, attempt_id, leaf, payload_hash, source, status)
         VALUES ($1, $2, $3, $3, 'external', $4::text::ballot_status)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::from(attempt))
    .bind([5u8; 32].as_slice())
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// The cipher-tally hash of [`tally`].
const TALLY: [u8; 32] = [0x7a; 32];

/// The tally row, posted at `at`.
async fn tally(pool: &PgPool, attempt: AttemptId, at: i64) {
    sqlx::query(
        "INSERT INTO tally (attempt_id, counted_list_hash, counted_count, cipher_tally_hash,
                            cipher_tally_ref, computed_at)
         VALUES ($1, $2, 1, $2, '{}', to_timestamp($3))",
    )
    .bind(Uuid::from(attempt))
    .bind(TALLY.as_slice())
    .bind(at as f64)
    .execute(pool)
    .await
    .unwrap();
}

/// A tally attestation of `hash` by verifier `v` at `at`.
async fn attestation(pool: &PgPool, attempt: AttemptId, v: u8, hash: [u8; 32], at: i64) {
    attest(pool, attempt, "tally", v, hash, at).await;
}

/// A result attestation of `hash` by verifier `v` at `at`.
async fn result_attestation(pool: &PgPool, attempt: AttemptId, v: u8, hash: [u8; 32], at: i64) {
    attest(pool, attempt, "result", v, hash, at).await;
}

async fn attest(pool: &PgPool, attempt: AttemptId, subject: &str, v: u8, hash: [u8; 32], at: i64) {
    sqlx::query(
        "INSERT INTO tally_attestation (attempt_id, verifier, subject, attested_hash, tx_hash,
                                        block_number, created_at)
         VALUES ($1, $2, $3::attestation_subject, $4, $4, 1, to_timestamp($5))",
    )
    .bind(Uuid::from(attempt))
    .bind([v; 20].as_slice())
    .bind(subject)
    .bind(hash.as_slice())
    .bind(at as f64)
    .execute(pool)
    .await
    .unwrap();
}

/// A partial of party `party` at `at`.
async fn partial(pool: &PgPool, attempt: AttemptId, party: i16, at: i64) {
    sqlx::query(
        "INSERT INTO partial_decryption (id, attempt_id, party_index, share_hash, share_ref,
                                         status, created_at)
         VALUES ($1, $2, $3, $4, '{}', 'posted', to_timestamp($5))",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::from(attempt))
    .bind(party)
    .bind([party as u8; 32].as_slice())
    .bind(at as f64)
    .execute(pool)
    .await
    .unwrap();
}

/// The result hash of [`result`].
const RESULT: [u8; 32] = [9; 32];

async fn result(pool: &PgPool, attempt: AttemptId) {
    sqlx::query("INSERT INTO result (attempt_id, result, result_hash) VALUES ($1, '{}', $2)")
        .bind(Uuid::from(attempt))
        .bind(RESULT.as_slice())
        .execute(pool)
        .await
        .unwrap();
}

/// `missing_authorities` of the election read.
async fn missing_authorities(app: &Router, election: Uuid) -> Value {
    let (status, body) = common::fetch(app, &format!("/v1/elections/{election}")).await;
    assert_eq!(status, 200, "{body}");
    body["missing_authorities"].clone()
}

// ---- the start and end times ----

/// [EL-17], [SM-38]: before its start time an attempt in `ready` is left alone; once the time is
/// reached the scheduler runs the guarded start (actor `scheduler`, the freeze and `initialize`).
#[sqlx::test(migrations = "db/migrations")]
async fn the_start_time_starts_the_attempt(pool: PgPool) {
    let attempt = attempt_in(&pool, "ready").await;
    let (start, _) = times(&pool, attempt).await;
    let s = Setup::new(&pool, Phase::Uninitialized);

    assert_eq!(s.tick_at(start - 1).await, 0);
    assert_eq!(outcome(&pool, attempt).await.0, "ready");
    assert!(rows(&pool, attempt).await.is_empty());

    assert_eq!(s.tick_at(start).await, 1);
    assert_eq!(outcome(&pool, attempt).await.0, "starting");
    assert_eq!(rows(&pool, attempt).await, [row("ready", "starting", None)]);
    assert_eq!(s.board.calls(), ["initialize"]);
}

/// [EL-17]: at the start time with an authority missing the attempt stays in `ready`, nothing is
/// written (no `state_transition` row, no board operation), and the election read reports the
/// number of missing authorities until they register; then the next tick starts it.
#[sqlx::test(migrations = "db/migrations")]
async fn a_scheduled_start_with_an_authority_missing_stays_ready(pool: PgPool) {
    let attempt = attempt_in(&pool, "ready").await;
    let election = election_of(&pool, attempt.into()).await;
    let missing = common::try_participant(&pool, election, "a2", "authority", None)
        .await
        .unwrap();
    let app = common::app(pool.clone());
    assert_eq!(
        missing_authorities(&app, election).await,
        Value::Null,
        "before the start time"
    );

    sqlx::query("UPDATE election SET start_at = now() - interval '1 minute' WHERE id = $1")
        .bind(election)
        .execute(&pool)
        .await
        .unwrap();
    let board = Recorder::new(Phase::Uninitialized);
    let scheduler = Scheduler::new(
        pool.clone(),
        engine(&pool, &board),
        system_clock(),
        Arc::new(Tally::default()),
    );
    for _ in 0..2 {
        assert_eq!(scheduler.tick().await.unwrap(), 0);
    }
    assert_eq!(outcome(&pool, attempt).await.0, "ready");
    assert!(rows(&pool, attempt).await.is_empty());
    assert!(board.calls().is_empty());
    assert_eq!(missing_authorities(&app, election).await, 1);

    sqlx::query("UPDATE participant SET credential_kind = 'p256', credential = $2 WHERE id = $1")
        .bind(missing)
        .bind([8u8; 64].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        missing_authorities(&app, election).await,
        Value::Null,
        "registered"
    );
    assert_eq!(scheduler.tick().await.unwrap(), 1);
    assert_eq!(rows(&pool, attempt).await, [row("ready", "starting", None)]);
}

/// [SM-38]: an attempt in `in_progress` is closed only after its end time (board `close`), and a
/// repeated tick does not close it again.
#[sqlx::test(migrations = "db/migrations")]
async fn the_end_time_closes_the_attempt(pool: PgPool) {
    let attempt = attempt_in(&pool, "in_progress").await;
    ballot(&pool, attempt, "on_chain").await; // keeps it in stopped afterwards
    let (_, end) = times(&pool, attempt).await;
    let s = Setup::new(&pool, Phase::Open);

    assert_eq!(s.tick_at(end).await, 0);
    assert_eq!(outcome(&pool, attempt).await.0, "in_progress");
    assert_eq!(s.tick_at(end + 1).await, 1);
    assert_eq!(s.tick_at(end + 1).await, 0);
    assert_eq!(outcome(&pool, attempt).await.0, "stopped");
    assert_eq!(
        rows(&pool, attempt).await,
        [row("in_progress", "stopped", None)]
    );
    assert_eq!(s.board.calls(), ["close"]);
}

// ---- Stopped ----

/// [BS-19]: an attempt in `stopped` with no pending ballot (final statuses only) moves to
/// `finishing` and the tally hook runs, once.
#[sqlx::test(migrations = "db/migrations")]
async fn stopped_with_no_pending_ballot_moves_to_finishing(pool: PgPool) {
    let attempt = attempt_in(&pool, "stopped").await;
    for status in ["verified", "rejected", "skipped"] {
        ballot(&pool, attempt, status).await;
    }
    let (_, end) = times(&pool, attempt).await;
    let s = Setup::new(&pool, Phase::Closed);

    assert_eq!(s.tick_at(end + 1).await, 1);
    assert_eq!(s.tick_at(end + 2).await, 0, "no tally yet: no deadline");
    assert_eq!(outcome(&pool, attempt).await, ("finishing".into(), None));
    assert_eq!(
        rows(&pool, attempt).await,
        [row("stopped", "finishing", None)]
    );
    assert!(s.board.calls().is_empty());
    assert_eq!(*s.tally.0.lock().unwrap(), [attempt]);
}

/// [BS-19], [SM-38]: a ballot still pending stays in `stopped` up to and at `end_at` +
/// `verification_window_secs`; after it, the attempt fails with `verification_timeout` (board
/// `fail`).
#[sqlx::test(migrations = "db/migrations")]
async fn a_ballot_pending_after_the_verification_window_fails_the_attempt(pool: PgPool) {
    let attempt = attempt_in(&pool, "stopped").await;
    ballot(&pool, attempt, "verified").await;
    ballot(&pool, attempt, "on_chain").await;
    let (_, end) = times(&pool, attempt).await;
    let s = Setup::new(&pool, Phase::Closed);

    assert_eq!(s.tick_at(end + 3600).await, 0);
    assert_eq!(outcome(&pool, attempt).await.0, "stopped");
    assert_eq!(s.tick_at(end + 3601).await, 1);
    assert_eq!(
        outcome(&pool, attempt).await,
        ("failed".into(), Some("verification_timeout".into()))
    );
    assert_eq!(
        rows(&pool, attempt).await,
        [row("stopped", "failed", Some("verification_timeout"))]
    );
    assert_eq!(s.board.calls(), ["fail:verification_timeout"]);
    assert!(s.tally.0.lock().unwrap().is_empty());
}

// ---- Finishing ----

/// Ticks an attempt in `finishing` at `quiet` (nothing happens) and at `due` (it fails with
/// `reason`, board `fail`, one row).
async fn fails_after(pool: &PgPool, attempt: AttemptId, quiet: i64, due: i64, reason: &str) {
    let s = Setup::new(pool, Phase::Closed);
    assert_eq!(s.tick_at(quiet).await, 0, "{reason}: at {quiet}");
    assert_eq!(outcome(pool, attempt).await.0, "finishing", "{reason}");
    assert_eq!(s.tick_at(due).await, 1, "{reason}: at {due}");
    assert_eq!(s.tick_at(due + 1).await, 0, "{reason}: repeated");
    assert_eq!(
        outcome(pool, attempt).await,
        ("failed".into(), Some(reason.into()))
    );
    assert_eq!(
        rows(pool, attempt).await,
        [row("finishing", "failed", Some(reason))]
    );
    assert_eq!(s.board.calls(), [format!("fail:{reason}")]);
}

/// [SM-38], BA-16: fewer than *q* attestations of the posted tally by `postTally` +
/// `attestation_window_secs` (one of another hash, the *q*-th one late) fail the attempt with
/// `attestation_timeout`, only after that deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn too_few_tally_attestations_fail_with_attestation_timeout(pool: PgPool) {
    let attempt = attempt_in(&pool, "finishing").await;
    let posted = 2_000_000_000;
    tally(&pool, attempt, posted).await;
    attestation(&pool, attempt, 1, TALLY, posted + 10).await;
    attestation(&pool, attempt, 2, [0x99; 32], posted + 10).await;
    attestation(&pool, attempt, 3, TALLY, posted + 3700).await;
    fails_after(
        &pool,
        attempt,
        posted + 3600,
        posted + 3601,
        "attestation_timeout",
    )
    .await;
}

/// [SM-38], BA-23: with the decryption window opened at the *q*-th attestation, fewer than *t*
/// partials by its opening + `decryption_window_secs` (a late one not counted) fail the attempt
/// with `threshold_not_reached`, only after that deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn too_few_partials_fail_with_threshold_not_reached(pool: PgPool) {
    let attempt = attempt_in(&pool, "finishing").await;
    let posted = 2_000_000_000;
    tally(&pool, attempt, posted).await;
    attestation(&pool, attempt, 1, TALLY, posted + 10).await;
    attestation(&pool, attempt, 2, TALLY, posted + 20).await;
    partial(&pool, attempt, 2, posted + 30).await;
    partial(&pool, attempt, 1, posted + 20 + 3601).await;
    let deadline = posted + 20 + 3600;
    fails_after(
        &pool,
        attempt,
        deadline,
        deadline + 1,
        "threshold_not_reached",
    )
    .await;
}

/// An attempt in `finishing` with its tally attested at `posted` + 20 and *t* partials; returns
/// its result deadline.
async fn decrypted(pool: &PgPool, attempt: AttemptId, posted: i64) -> i64 {
    tally(pool, attempt, posted).await;
    attestation(pool, attempt, 1, TALLY, posted + 10).await;
    attestation(pool, attempt, 2, TALLY, posted + 20).await;
    partial(pool, attempt, 2, posted + 30).await;
    partial(pool, attempt, 1, posted + 40).await;
    posted + 20 + 3600 + 3600
}

/// [SM-23], [SM-38], BA-23, ADR-0067: *t* partials but no result hash with *q* result
/// attestations by the decryption window's end + `result_window_secs` (*q* − 1 of one hash, one
/// of another, the *q*-th one late), and a `result` row does not change it, fail the attempt with
/// `invalid_partials`, only after that deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn no_attested_result_after_the_result_window_fails_with_invalid_partials(pool: PgPool) {
    let attempt = attempt_in(&pool, "finishing").await;
    let deadline = decrypted(&pool, attempt, 2_000_000_000).await;
    result_attestation(&pool, attempt, 1, RESULT, deadline - 10).await;
    result_attestation(&pool, attempt, 2, [0x99; 32], deadline - 10).await;
    result_attestation(&pool, attempt, 3, RESULT, deadline + 1).await;
    result(&pool, attempt).await;
    fails_after(&pool, attempt, deadline, deadline + 1, "invalid_partials").await;
}

/// [SM-23]: *t* partials and a result hash with *q* result attestations by the result deadline,
/// but no `result` row yet, leave the attempt in `finishing` with no `fail` on the board, however
/// late the tick.
#[sqlx::test(migrations = "db/migrations")]
async fn an_attested_result_without_its_row_is_not_failed(pool: PgPool) {
    let attempt = attempt_in(&pool, "finishing").await;
    let deadline = decrypted(&pool, attempt, 2_000_000_000).await;
    result_attestation(&pool, attempt, 1, RESULT, deadline - 20).await;
    result_attestation(&pool, attempt, 2, RESULT, deadline).await;

    let s = Setup::new(&pool, Phase::Tallying);
    assert_eq!(s.tick_at(deadline + 1_000_000).await, 0);
    assert_eq!(outcome(&pool, attempt).await, ("finishing".into(), None));
    assert!(rows(&pool, attempt).await.is_empty());
    assert!(s.board.calls().is_empty());
}

/// [SM-38]: an attempt in `finishing` that met every deadline (an attested result is there), or
/// has no tally yet, is never failed, however late the tick.
#[sqlx::test(migrations = "db/migrations")]
async fn finishing_on_time_or_before_the_tally_is_left_alone(pool: PgPool) {
    let on_time = attempt_in(&pool, "finishing").await;
    let posted = 2_000_000_000;
    let deadline = decrypted(&pool, on_time, posted).await;
    result_attestation(&pool, on_time, 1, RESULT, deadline - 20).await;
    result_attestation(&pool, on_time, 2, RESULT, deadline - 10).await;
    result(&pool, on_time).await;
    let no_tally = attempt_in(&pool, "finishing").await;

    let s = Setup::new(&pool, Phase::Closed);
    assert_eq!(s.tick_at(posted + 1_000_000).await, 0);
    for attempt in [on_time, no_tally] {
        assert_eq!(outcome(&pool, attempt).await, ("finishing".into(), None));
        assert!(rows(&pool, attempt).await.is_empty());
    }
    assert!(s.board.calls().is_empty());
}

// ---- board and scheduler together ----

async fn registered_election(pool: &PgPool, cast: &Cast, min_counted: i32) -> (AttemptId, Uuid) {
    let attempt = attempt_in(pool, "ready").await;
    let election = election_of(pool, attempt.into()).await;
    let verifiers: Vec<_> = cast.verifiers.iter().map(|v| v.address()).collect();
    sqlx::query("UPDATE election SET verifier_set = $2, min_counted = $3 WHERE id = $1")
        .bind(election)
        .bind(sqlx::types::Json(verifiers))
        .bind(min_counted)
        .execute(pool)
        .await
        .unwrap();
    let authority = cast.f.k1.address();
    common::try_participant(
        pool,
        election,
        "a2",
        "authority",
        Some(("secp256k1", authority.as_slice())),
    )
    .await
    .unwrap();
    let voter = cast.voters[0].address();
    let voter_id = common::try_participant(
        pool,
        election,
        "v1",
        "voter",
        Some(("secp256k1", voter.as_slice())),
    )
    .await
    .unwrap();
    (attempt, voter_id)
}

async fn submit_frozen_ballot(pool: &PgPool, board: &DbBoard, voter_id: Uuid, cast: &Cast) {
    let (leaf, proof): (Vec<u8>, Vec<Vec<u8>>) =
        sqlx::query_as("SELECT leaf, proof FROM eligibility WHERE participant_id = $1")
            .bind(voter_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let leaf = B256::try_from(leaf.as_slice()).unwrap();
    let proof = proof
        .iter()
        .map(|p| B256::try_from(p.as_slice()).unwrap())
        .collect();
    let mut ballot = rules::draft(cast, rules::Actor::Voter(0), proof, b"counted ballot");
    let metadata = ballot_metadata(board.chain_id(), board.address(), leaf);
    let hash = no_chain_ballot_signature_hash(&metadata, keccak256(&ballot.bytes));
    ballot.signature = cast.voters[0].sign_hash(hash).unwrap().to_vec().into();
    board.submit_ballot(ballot).await.unwrap();
}

async fn signed_attestation(
    board: &DbBoard,
    verifier: &dyn OperatorSigner,
    subject: AttestationSubject,
    hash: B256,
) {
    let attestation = rules::attestation(board, verifier.address(), subject, hash);
    let signature = verifier
        .sign_hash(keccak256(attestation.abi_encode()))
        .unwrap();
    board
        .attest(attestation, signature.to_vec().into())
        .await
        .unwrap();
}

async fn assert_board_state(
    pool: &PgPool,
    attempt: AttemptId,
    board: &DbBoard,
    state: AttemptState,
    phase: Phase,
    reason: Option<&str>,
) {
    assert_eq!(
        outcome(pool, attempt).await,
        (state.to_string(), reason.map(str::to_owned))
    );
    assert_eq!(board.phase().await.unwrap(), phase);
}

/// [BS-19], [BS-24], [SM-22], [SM-23], [SM-38] The scheduler and the real board agree at each
/// deadline. A quorum on a single result hash prevents failure and lets the engine reconcile
/// the posted result, even after the result window.
#[sqlx::test(migrations = "db/migrations")]
async fn real_board_and_scheduler_agree_on_failure_and_completion(pool: PgPool) {
    use AttemptState as State;
    const WINDOW: i64 = 3600;
    let cast = Cast::new().await;
    let authority_leaf = leaf(
        Role::Authority,
        CredentialKind::Secp256k1,
        cast.f.k1.address().as_slice(),
        0,
    );
    let now = Arc::new(AtomicI64::new(0));
    let clock: Clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let set_time = |at| now.store(at, Ordering::SeqCst);
    let operator = cast.f.operator.clone();
    let engine =
        Lifecycle::no_chain_with_clock(pool.clone(), operator.clone(), B256::ZERO, clock.clone());
    let scheduler = Scheduler::new(
        pool.clone(),
        engine.clone(),
        clock.clone(),
        Arc::new(NoTally),
    );

    for failure in [
        Some(VERIFICATION_TIMEOUT),
        Some(ATTESTATION_TIMEOUT),
        Some(THRESHOLD_NOT_REACHED),
        Some(INVALID_PARTIALS),
        None,
    ] {
        let min_counted = if failure == Some(ATTESTATION_TIMEOUT) {
            2
        } else {
            1
        };
        let (attempt, voter) = registered_election(&pool, &cast, min_counted).await;
        let board = DbBoard::with_clock(pool.clone(), operator.clone(), attempt, clock.clone());
        let assert_state = async |state, phase, reason| {
            assert_board_state(&pool, attempt, &board, state, phase, reason).await;
        };
        let (start, end) = times(&pool, attempt).await;
        assert_state(State::Ready, Phase::Uninitialized, None).await;
        set_time(start);
        assert_eq!(scheduler.tick().await.unwrap(), 1);
        assert_state(State::Starting, Phase::Locked, None).await;
        board.publish_keys(PublishedKeys::default()).await.unwrap();
        engine
            .run(attempt, Edge::Unlock, Actor::Core)
            .await
            .unwrap();
        assert_state(State::InProgress, Phase::Open, None).await;
        submit_frozen_ballot(&pool, &board, voter, &cast).await;

        set_time(end);
        assert_eq!(scheduler.tick().await.unwrap(), 0);
        assert_state(State::InProgress, Phase::Open, None).await;
        set_time(end + 1);
        assert_eq!(scheduler.tick().await.unwrap(), 1);
        assert_state(State::Stopped, Phase::Closed, None).await;

        let (deadline, state, phase) = if failure == Some(VERIFICATION_TIMEOUT) {
            (end + WINDOW, State::Stopped, Phase::Closed)
        } else {
            board
                .post_verification(rules::batch(&[(0, BallotStatus::Verified, 0)]))
                .await
                .unwrap();
            assert_eq!(scheduler.tick().await.unwrap(), 1);
            // Give the tally its own post time after the attempt enters Finishing.
            let posted = end + 2;
            set_time(posted);
            board.post_tally(rules::tally(1)).await.unwrap();
            assert_state(State::Finishing, Phase::Tallying, None).await;
            for (offset, verifier) in [1, 2].into_iter().zip(&cast.verifiers) {
                set_time(posted + offset);
                signed_attestation(
                    &board,
                    &**verifier,
                    AttestationSubject::Tally,
                    rules::tally_hash(),
                )
                .await;
            }
            let opened = posted + 2;
            let deadline = match failure {
                Some(ATTESTATION_TIMEOUT) => posted + WINDOW,
                Some(THRESHOLD_NOT_REACHED) => {
                    rules::core_partial(&board, 0).await.unwrap();
                    opened + WINDOW
                }
                _ => {
                    rules::core_partial(&board, 0).await.unwrap();
                    let partial = rules::partial(&board, authority_leaf, 0);
                    let signature = cast
                        .f
                        .k1
                        .sign_hash(keccak256(partial.abi_encode()))
                        .unwrap();
                    board
                        .post_partial(
                            partial,
                            Submitter::Party {
                                signature: signature.to_vec().into(),
                            },
                        )
                        .await
                        .unwrap();
                    opened + 2 * WINDOW
                }
            };
            (deadline, State::Finishing, Phase::Tallying)
        };

        let result = Bytes::from_static(b"the result");
        set_time(deadline);
        if matches!(failure, Some(INVALID_PARTIALS) | None) {
            let hash = keccak256(&result);
            let second_hash = if failure.is_some() {
                keccak256(b"another result")
            } else {
                hash
            };
            for (verifier, hash) in cast.verifiers.iter().zip([hash, second_hash]) {
                signed_attestation(&board, &**verifier, AttestationSubject::Result, hash).await;
            }
        }
        assert_eq!(
            scheduler.tick().await.unwrap(),
            0,
            "{failure:?} at deadline"
        );
        assert_state(state, phase, None).await;

        set_time(deadline + 1);
        if let Some(reason) = failure {
            assert_eq!(
                scheduler.tick().await.unwrap(),
                1,
                "{reason} after deadline"
            );
            assert_state(State::Failed, Phase::Failed, failure).await;
            let log = board.log(0).await.unwrap();
            let last = log.last().unwrap();
            assert_eq!(last.kind, u8::from(BoardEntryKind::Transition));
            assert_eq!(last.timestamp, (deadline + 1) as u64);
            let transition = Transition::abi_decode(&last.payload).unwrap();
            assert_eq!(transition.action, u8::from(TransitionAction::Fail));
            assert_eq!(transition.reason, reason);
        } else {
            assert_eq!(
                scheduler.tick().await.unwrap(),
                0,
                "the attested result can still be posted"
            );
            assert_state(State::Finishing, Phase::Tallying, None).await;
            board.post_result(result).await.unwrap();
            assert!(engine.reconcile(attempt).await.unwrap());
            assert_state(State::Finished, Phase::Finished, None).await;
        }
        assert_eq!(scheduler.tick().await.unwrap(), 0, "terminal attempt");
        verify_log(&board.log(0).await.unwrap(), operator.address()).unwrap();
    }
}

/// BA-16 [SM-23]: the decryption window is opened by the q-th accepted attestation
/// even when the timestamp of a later append moves backward.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #38"]
async fn scheduler_uses_board_quorum_after_clock_rollback(pool: PgPool) {
    const WINDOW: i64 = 3600;
    let cast = Cast::new().await;
    let now = Arc::new(AtomicI64::new(0));
    let clock: Clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let set_time = |at| now.store(at, Ordering::SeqCst);
    let operator = cast.f.operator.clone();
    let engine =
        Lifecycle::no_chain_with_clock(pool.clone(), operator.clone(), B256::ZERO, clock.clone());
    let scheduler = Scheduler::new(
        pool.clone(),
        engine.clone(),
        clock.clone(),
        Arc::new(NoTally),
    );
    let (attempt, voter) = registered_election(&pool, &cast, 1).await;
    let board = DbBoard::with_clock(pool.clone(), operator, attempt, clock);
    let (start, end) = times(&pool, attempt).await;

    set_time(start);
    assert_eq!(scheduler.tick().await.unwrap(), 1);
    board.publish_keys(PublishedKeys::default()).await.unwrap();
    engine
        .run(attempt, Edge::Unlock, Actor::Core)
        .await
        .unwrap();
    submit_frozen_ballot(&pool, &board, voter, &cast).await;
    board
        .post_verification(rules::batch(&[(0, BallotStatus::Verified, 0)]))
        .await
        .unwrap();
    set_time(end + 1);
    assert_eq!(scheduler.tick().await.unwrap(), 1);
    assert_eq!(scheduler.tick().await.unwrap(), 1);
    let posted = end + 2;
    set_time(posted);
    board.post_tally(rules::tally(1)).await.unwrap();
    for (offset, verifier) in [100, 110, 105].into_iter().zip(&cast.verifiers) {
        set_time(posted + offset);
        signed_attestation(
            &board,
            &**verifier,
            AttestationSubject::Tally,
            rules::tally_hash(),
        )
        .await;
    }

    let decryption_deadline = posted + 110 + WINDOW;
    set_time(decryption_deadline);
    rules::core_partial(&board, 0).await.unwrap();
    let authority = cast.f.k1.address();
    let leaf = leaf(
        Role::Authority,
        CredentialKind::Secp256k1,
        authority.as_slice(),
        0,
    );
    let partial = rules::partial(&board, leaf, 0);
    let signature = cast
        .f
        .k1
        .sign_hash(keccak256(partial.abi_encode()))
        .unwrap();
    board
        .post_partial(
            partial,
            Submitter::Party {
                signature: signature.to_vec().into(),
            },
        )
        .await
        .unwrap();

    set_time(decryption_deadline + WINDOW);
    assert_eq!(scheduler.tick().await.unwrap(), 0);
    set_time(decryption_deadline + WINDOW + 1);
    assert_eq!(scheduler.tick().await.unwrap(), 1);
    assert_board_state(
        &pool,
        attempt,
        &board,
        AttemptState::Failed,
        Phase::Failed,
        Some(INVALID_PARTIALS),
    )
    .await;
}

// ---- restart safety ----

/// Two schedulers ticking at once past a deadline apply the transition once: one row, one board
/// operation.
#[sqlx::test(migrations = "db/migrations")]
async fn two_concurrent_ticks_apply_one_transition(pool: PgPool) {
    let attempt = attempt_in(&pool, "stopped").await;
    ballot(&pool, attempt, "on_chain").await;
    let (_, end) = times(&pool, attempt).await;
    let (a, b) = (
        Setup::new(&pool, Phase::Closed),
        Setup::new(&pool, Phase::Closed),
    );
    a.now.store(end + 3601, Ordering::SeqCst);
    b.now.store(end + 3601, Ordering::SeqCst);

    let (x, y) = tokio::join!(a.scheduler.tick(), b.scheduler.tick());
    assert_eq!(x.unwrap() + y.unwrap(), 1);
    assert_eq!(
        rows(&pool, attempt).await,
        [row("stopped", "failed", Some("verification_timeout"))]
    );
    assert_eq!(a.board.calls().len() + b.board.calls().len(), 1);
}

/// The worker loop ticks and stops when told to.
#[sqlx::test(migrations = "db/migrations")]
async fn the_worker_ticks_and_stops_on_shutdown(pool: PgPool) {
    let attempt = attempt_in(&pool, "stopped").await;
    let s = Setup::new(&pool, Phase::Closed);
    let (stop, stopped) = watch::channel(false);
    let worker = tokio::spawn(s.scheduler.run(Duration::from_millis(20), stopped));
    for _ in 0..250 {
        if outcome(&pool, attempt).await.0 == "finishing" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(outcome(&pool, attempt).await.0, "finishing");
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the worker stops")
        .unwrap();
}
