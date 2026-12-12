//! The attempt state machine (`elections::transitions`, overview §8, BA-15): every edge of #142's
//! scope, a refusal from every other state, the board-first atomicity and its reconciliation, and
//! the start, stop and cancel endpoints. The engine tests run on a recording `BulletinBoard`
//! double and a recording DKG hook; the endpoint tests on `DbBoard`. Needs `DATABASE_URL` (a role
//! that may `CREATE DATABASE`).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::future::join_all;
use futures_util::stream::{self, BoxStream};
use http_body_util::BodyExt;
use protocol::board::{
    Attestation, BallotSubmission, BallotVerification, CipherTally, DkgMessage, Eligibility,
    PartialDecryption, PublishedKeys,
};
use protocol::encoding::{BlobRef, ElectionConfig, Party};
use protocol::ids::AttemptId;
use rayshomar_core::bulletin::{
    BoardError, BoardEvent, BoardResult, BulletinBoard, Cursor, Phase, Receipt, Submitter,
};
use rayshomar_core::elections::transitions::{
    Actor, AttemptState, Boards, DkgHook, Edge, Lifecycle, Transitioned,
};
use rayshomar_core::error::ApiError;
use rayshomar_core::secrets::BoxFuture;
use rayshomar_core::storage::MAX_CONNECTIONS;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

// ---- the doubles ----

/// A board that only keeps a phase and records the operations it is asked for; it refuses every
/// operation while `refuse` is set.
#[derive(Debug)]
struct Recorder {
    phase: Mutex<Phase>,
    calls: Mutex<Vec<&'static str>>,
    refuse: AtomicBool,
}

impl Recorder {
    fn new(phase: Phase) -> Arc<Self> {
        Arc::new(Self {
            phase: Mutex::new(phase),
            calls: Mutex::new(Vec::new()),
            refuse: AtomicBool::new(false),
        })
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn op(&self, name: &'static str, next: Phase) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async move {
            let mut phase = self.phase.lock().unwrap();
            if self.refuse.load(Ordering::SeqCst) {
                return Err(BoardError::WrongPhase(*phase));
            }
            self.calls.lock().unwrap().push(name);
            *phase = next;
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
        self.op("initialize", Phase::Locked)
    }

    fn post_dkg_message(&self, _: DkgMessage, _: Submitter) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn publish_keys(&self, _: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async { Err(BoardError::NotImplemented) })
    }

    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("unlock", Phase::Open)
    }

    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("stop", Phase::Closed)
    }

    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("close", Phase::Closed)
    }

    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("cancel", Phase::Cancelled)
    }

    fn abort(&self, reason: String, _: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>> {
        assert_eq!(reason, "dkg_aborted");
        self.op("abort", Phase::Failed)
    }

    fn fail(&self, _: String) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.op("fail", Phase::Failed)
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

/// A DKG hook that records the attempts it is called for.
#[derive(Debug, Default)]
struct Hook(Mutex<Vec<AttemptId>>);

impl DkgHook for Hook {
    fn started(&self, attempt: AttemptId) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().push(attempt);
        Box::pin(async {})
    }
}

fn engine(pool: &PgPool, board: &Arc<Recorder>, hook: &Arc<Hook>) -> Lifecycle {
    let board = board.clone();
    let boards: Boards = Arc::new(move |_| board.clone() as Arc<dyn BulletinBoard>);
    let operator = Address::repeat_byte(0x0c);
    Lifecycle::new(pool.clone(), boards, hook.clone(), operator, B256::ZERO)
}

// ---- the database ----

/// An attempt 1 in `state` of a fresh election with *t* = 2 and one registered authority, so the
/// start guard passes; returns the attempt.
async fn attempt_in(pool: &PgPool, state: AttemptState) -> AttemptId {
    let attempt = common::attempt(pool).await;
    let election: Uuid =
        sqlx::query_scalar("SELECT election_id FROM election_attempt WHERE id = $1")
            .bind(attempt)
            .fetch_one(pool)
            .await
            .unwrap();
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

async fn set_state(pool: &PgPool, attempt: Uuid, state: AttemptState) {
    sqlx::query("UPDATE election_attempt SET state = $2::text::attempt_state WHERE id = $1")
        .bind(attempt)
        .bind(state.as_str())
        .execute(pool)
        .await
        .unwrap();
}

async fn state(pool: &PgPool, attempt: AttemptId) -> String {
    sqlx::query_scalar("SELECT state::text FROM election_attempt WHERE id = $1")
        .bind(Uuid::from(attempt))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn failure_reason(pool: &PgPool, attempt: AttemptId) -> Option<String> {
    sqlx::query_scalar("SELECT failure_reason FROM election_attempt WHERE id = $1")
        .bind(Uuid::from(attempt))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// One `state_transition` row: from, to, actor, reason and request ID.
type Row = (String, String, String, Option<String>, Option<String>);

async fn rows(pool: &PgPool, attempt: AttemptId) -> Vec<Row> {
    sqlx::query_as(
        "SELECT from_state::text, to_state::text, actor, reason, request_id
         FROM state_transition WHERE attempt_id = $1 ORDER BY id",
    )
    .bind(Uuid::from(attempt))
    .fetch_all(pool)
    .await
    .unwrap()
}

fn row(from: &str, to: &str, actor: &str, reason: Option<&str>, request: Option<Uuid>) -> Row {
    (
        from.into(),
        to.into(),
        actor.into(),
        reason.map(Into::into),
        request.map(|r| r.to_string()),
    )
}

fn blame() -> BlobRef {
    BlobRef {
        strategy: 1,
        hash: keccak256([1]),
        size: 1,
        uri: String::new(),
    }
}

fn fail(reason: &str) -> Edge {
    Edge::Fail {
        reason: reason.into(),
    }
}

// ---- the edges ----

/// Every edge of the scope, from each state it leaves (overview §8, BA-15): the new state, one
/// `state_transition` row with its actor, reason and request ID, the board operation (`initialize`
/// for start, none for Finishing and a cancel in `ready`) and the failure reason of `failed`; the
/// start then calls the DKG hook.
#[sqlx::test(migrations = "db/migrations")]
async fn every_edge_moves_the_attempt_and_records_it(pool: PgPool) {
    use AttemptState as S;
    let request_id = Uuid::now_v7();
    let interface = Actor::Interface { request_id };
    /// Edge, from, board phase, actor, to, board operation, reason.
    type Case = (
        Edge,
        S,
        Phase,
        Actor,
        S,
        Option<&'static str>,
        Option<&'static str>,
    );
    #[rustfmt::skip]
    let cases: Vec<Case> = vec![
        // start: ready → starting, the freeze, then board initialize after the commit.
        (Edge::Start, S::Ready, Phase::Uninitialized, interface, S::Starting, Some("initialize"), None),
        // stop: in_progress → stopped, board stop.
        (Edge::Stop, S::InProgress, Phase::Open, interface, S::Stopped, Some("stop"), None),
        // close at the end time: in_progress → stopped, board close.
        (Edge::Close, S::InProgress, Phase::Open, Actor::Scheduler, S::Stopped, Some("close"), None),
        // cancel: ready (no board yet), starting after initialize (before it: the resume test),
        // in_progress.
        (Edge::Cancel, S::Ready, Phase::Uninitialized, interface, S::Cancelled, None, Some("requested")),
        (Edge::Cancel, S::Starting, Phase::Locked, interface, S::Cancelled, Some("cancel"), Some("requested")),
        (Edge::Cancel, S::InProgress, Phase::Open, interface, S::Cancelled, Some("cancel"), Some("requested")),
        // unlock after the DKG: starting → in_progress, board unlock.
        (Edge::Unlock, S::Starting, Phase::Locked, Actor::Core, S::InProgress, Some("unlock"), None),
        // abort: starting → failed, board abort, reason dkg_aborted.
        (Edge::Abort { blame: blame() }, S::Starting, Phase::Locked, Actor::Core, S::Failed, Some("abort"), Some("dkg_aborted")),
        // stopped → finishing, no board operation until #42.
        (Edge::Finish, S::Stopped, Phase::Closed, Actor::Scheduler, S::Finishing, None, None),
        // fail with a reason: from stopped and from finishing, board fail.
        (fail("verification_timeout"), S::Stopped, Phase::Closed, Actor::Scheduler, S::Failed, Some("fail"), Some("verification_timeout")),
        (fail("invalid_partials"), S::Finishing, Phase::Tallying, Actor::Scheduler, S::Failed, Some("fail"), Some("invalid_partials")),
    ];
    for (edge, from, phase, actor, to, call, reason) in cases {
        let case = format!("{edge:?} from {from}");
        let attempt = attempt_in(&pool, from).await;
        let board = Recorder::new(phase);
        let hook = Arc::new(Hook::default());
        let started = matches!(edge, Edge::Start);

        let done = engine(&pool, &board, &hook)
            .run(attempt, edge, actor)
            .await
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(
            done,
            Transitioned {
                attempt_no: 1,
                state: to
            },
            "{case}"
        );
        assert_eq!(state(&pool, attempt).await, to.as_str(), "{case}");
        let request = matches!(actor, Actor::Interface { .. }).then_some(request_id);
        let actor_name = match actor {
            Actor::Interface { .. } => "interface",
            Actor::Scheduler => "scheduler",
            Actor::Core => "core",
        };
        assert_eq!(
            rows(&pool, attempt).await,
            [row(from.as_str(), to.as_str(), actor_name, reason, request)],
            "{case}"
        );
        assert_eq!(
            board.calls(),
            call.into_iter().collect::<Vec<_>>(),
            "{case}"
        );
        let failure = reason.filter(|_| to == S::Failed).map(String::from);
        assert_eq!(failure_reason(&pool, attempt).await, failure, "{case}");
        let hooked: Vec<AttemptId> = if started { vec![attempt] } else { vec![] };
        assert_eq!(*hook.0.lock().unwrap(), hooked, "{case}");
    }
}

/// Every edge from every state it does not leave is a 409 with the edge's code (BA-15 point 4 for
/// the cancel: refused from `stopped` on), and writes nothing: the state, the rows and the board
/// stay as they were.
#[sqlx::test(migrations = "db/migrations")]
async fn every_edge_is_refused_from_every_other_state(pool: PgPool) {
    use AttemptState as S;
    let all = [
        S::Ready,
        S::Starting,
        S::InProgress,
        S::Stopped,
        S::Finishing,
        S::Finished,
        S::Cancelled,
        S::Failed,
    ];
    let edges: Vec<(Edge, &[S], &str)> = vec![
        (Edge::Start, &[S::Ready], "not_ready"),
        (Edge::Stop, &[S::InProgress], "not_in_progress"),
        (Edge::Close, &[S::InProgress], "not_in_progress"),
        (
            Edge::Cancel,
            &[S::Ready, S::Starting, S::InProgress],
            "cancel_not_allowed",
        ),
        (Edge::Unlock, &[S::Starting], "not_starting"),
        (
            Edge::Abort { blame: blame() },
            &[S::Starting],
            "not_starting",
        ),
        (Edge::Finish, &[S::Stopped], "not_stopped"),
        (
            fail("verification_timeout"),
            &[S::Stopped, S::Finishing],
            "fail_not_allowed",
        ),
    ];
    for (edge, leaves, code) in edges {
        for from in all.into_iter().filter(|s| !leaves.contains(s)) {
            let case = format!("{edge:?} from {from}");
            let attempt = attempt_in(&pool, from).await;
            // Before `initialize`, so the board says nothing about the state.
            let board = Recorder::new(Phase::Uninitialized);
            let hook = Arc::new(Hook::default());
            let refused = engine(&pool, &board, &hook)
                .run(attempt, edge.clone(), Actor::Scheduler)
                .await;
            match refused {
                Err(ApiError::Refused { code: c, message }) => {
                    assert_eq!(c, code, "{case}");
                    assert_eq!(message, format!("the attempt is in {from}"), "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(state(&pool, attempt).await, from.as_str(), "{case}");
            assert!(rows(&pool, attempt).await.is_empty(), "{case}");
            assert!(board.calls().is_empty(), "{case}");
            assert!(hook.0.lock().unwrap().is_empty(), "{case}");
        }
    }
}

/// [SM-25] BA-19: the start guard refuses, writing nothing, while an authority has no credential
/// (`authorities_missing`) and while *t* exceeds *n* (`threshold_above_parties`); neither calls the
/// DKG hook.
#[sqlx::test(migrations = "db/migrations")]
async fn the_start_guard_refuses_and_writes_nothing(pool: PgPool) {
    let attempt = attempt_in(&pool, AttemptState::Ready).await;
    let election: Uuid =
        sqlx::query_scalar("SELECT election_id FROM election_attempt WHERE id = $1")
            .bind(Uuid::from(attempt))
            .fetch_one(&pool)
            .await
            .unwrap();
    let board = Recorder::new(Phase::Uninitialized);
    let hook = Arc::new(Hook::default());
    let lifecycle = engine(&pool, &board, &hook);

    common::try_participant(&pool, election, "a2", "authority", None)
        .await
        .unwrap();
    let refused = lifecycle.run(attempt, Edge::Start, Actor::Core).await;
    assert!(
        matches!(&refused, Err(ApiError::Refused { code: "authorities_missing", message }) if message.starts_with("1 ")),
        "{refused:?}"
    );

    sqlx::query("DELETE FROM participant WHERE external_id = 'a2'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE election SET threshold = 3 WHERE id = $1")
        .bind(election)
        .execute(&pool)
        .await
        .unwrap();
    let refused = lifecycle.run(attempt, Edge::Start, Actor::Core).await;
    assert!(
        matches!(
            &refused,
            Err(ApiError::Refused {
                code: "threshold_above_parties",
                ..
            })
        ),
        "{refused:?}"
    );

    assert_eq!(state(&pool, attempt).await, "ready");
    assert!(rows(&pool, attempt).await.is_empty());
    assert!(hook.0.lock().unwrap().is_empty());
}

// ---- atomicity ----

/// Board first, then the DB: a board operation the board refuses rolls the transition back, so the
/// state and the rows stay as they were.
#[sqlx::test(migrations = "db/migrations")]
async fn a_refused_board_operation_writes_nothing(pool: PgPool) {
    let attempt = attempt_in(&pool, AttemptState::InProgress).await;
    let board = Recorder::new(Phase::Open);
    board.refuse.store(true, Ordering::SeqCst);
    let hook = Arc::new(Hook::default());
    let refused = engine(&pool, &board, &hook)
        .run(attempt, Edge::Stop, Actor::Core)
        .await;
    assert!(matches!(refused, Err(ApiError::Conflict(_))), "{refused:?}");
    assert_eq!(state(&pool, attempt).await, "in_progress");
    assert!(rows(&pool, attempt).await.is_empty());
}

/// The reconciliation: before a transition, an attempt whose board is ahead takes the board's
/// phase (actor `core`, reason `reconciled`) and the transition runs from there; at start-up
/// [`Lifecycle::reconcile_all`] does the same for every attempt that is not terminal, and never
/// moves one back.
#[sqlx::test(migrations = "db/migrations")]
async fn an_attempt_behind_its_board_is_reconciled(pool: PgPool) {
    let hook = Arc::new(Hook::default());
    let attempt = attempt_in(&pool, AttemptState::Starting).await;
    let board = Recorder::new(Phase::Open);
    let request_id = Uuid::now_v7();
    let done = engine(&pool, &board, &hook)
        .run(attempt, Edge::Stop, Actor::Interface { request_id })
        .await
        .unwrap();
    assert_eq!(done.state, AttemptState::Stopped);
    assert_eq!(
        rows(&pool, attempt).await,
        [
            row("starting", "in_progress", "core", Some("reconciled"), None),
            row(
                "in_progress",
                "stopped",
                "interface",
                None,
                Some(request_id)
            ),
        ]
    );

    let behind = attempt_in(&pool, AttemptState::Starting).await;
    // One board for every attempt: the stopped one above is behind it too.
    let board = Recorder::new(Phase::Cancelled);
    assert_eq!(
        engine(&pool, &board, &hook).reconcile_all().await.unwrap(),
        2
    );
    assert_eq!(state(&pool, attempt).await, "cancelled");
    assert_eq!(state(&pool, behind).await, "cancelled");
    assert_eq!(
        rows(&pool, behind).await,
        [row(
            "starting",
            "cancelled",
            "core",
            Some("reconciled"),
            None
        )]
    );

    let ahead = attempt_in(&pool, AttemptState::Finishing).await;
    let board = Recorder::new(Phase::Closed);
    assert_eq!(
        engine(&pool, &board, &hook).reconcile_all().await.unwrap(),
        0
    );
    assert_eq!(state(&pool, ahead).await, "finishing");
    assert!(rows(&pool, ahead).await.is_empty());
}

/// The Starting step: a start whose `initialize` fails after the commit still answers `starting`
/// with the freeze written, and calls no DKG hook; [`Lifecycle::reconcile_all`] then initializes
/// the board and calls the hook, and so does the next transition that leaves `starting`, before
/// its own board operation.
#[sqlx::test(migrations = "db/migrations")]
async fn an_initialize_that_failed_is_resumed(pool: PgPool) {
    let hook = Arc::new(Hook::default());
    let frozen = async |attempt: AttemptId| -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM eligibility WHERE attempt_id = $1")
            .bind(Uuid::from(attempt))
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let started = async |board: &Arc<Recorder>| {
        let attempt = attempt_in(&pool, AttemptState::Ready).await;
        board.refuse.store(true, Ordering::SeqCst);
        let done = engine(&pool, board, &hook)
            .run(attempt, Edge::Start, Actor::Core)
            .await
            .unwrap();
        assert_eq!(done.state, AttemptState::Starting);
        assert_eq!(frozen(attempt).await, 1);
        assert!(board.calls().is_empty());
        assert!(!hook.0.lock().unwrap().contains(&attempt));
        board.refuse.store(false, Ordering::SeqCst);
        attempt
    };

    let board = Recorder::new(Phase::Uninitialized);
    let attempt = started(&board).await;
    assert_eq!(
        engine(&pool, &board, &hook).reconcile_all().await.unwrap(),
        1
    );
    assert_eq!(board.calls(), ["initialize"]);
    assert_eq!(*hook.0.lock().unwrap(), [attempt]);
    assert_eq!(state(&pool, attempt).await, "starting");

    let board = Recorder::new(Phase::Uninitialized);
    let attempt = started(&board).await;
    engine(&pool, &board, &hook)
        .run(attempt, Edge::Cancel, Actor::Core)
        .await
        .unwrap();
    assert_eq!(board.calls(), ["initialize", "cancel"]);
    assert_eq!(state(&pool, attempt).await, "cancelled");
    assert_eq!(
        hook.0.lock().unwrap().len(),
        1,
        "no hook for a cancelled attempt"
    );
}

// ---- the endpoints ----

/// A POST with the valid token and an empty JSON body: status, `x-request-id` and JSON body.
async fn post(app: &Router, uri: &str) -> (StatusCode, Uuid, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {}", common::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let id = res.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, id, serde_json::from_slice(&bytes).unwrap())
}

/// An election through the API with one registered authority, so it can start; returns its ID
/// and its attempt.
async fn startable(app: &Router, pool: &PgPool, external_id: &str) -> (String, AttemptId) {
    let e = common::api_election(app, external_id).await;
    let election: Uuid = e.parse().unwrap();
    common::try_participant(pool, election, "a1", "authority", Some(("p256", &[7; 64])))
        .await
        .unwrap();
    let attempt: Uuid = sqlx::query_scalar("SELECT current_attempt_id FROM election WHERE id = $1")
        .bind(election)
        .fetch_one(pool)
        .await
        .unwrap();
    (e, AttemptId::try_from(attempt).unwrap())
}

/// Start, then cancel, through the Main API: each answers the attempt's number and new state, and
/// its row has actor `interface` and the request's `x-request-id`; a start again is a 409
/// `not_ready`, and a stop while the `DbBoard` is not open is refused by the board and writes
/// nothing.
#[sqlx::test(migrations = "db/migrations")]
async fn start_stop_and_cancel_requests(pool: PgPool) {
    let app = common::app_with_operator(pool.clone()).await;
    let (e, attempt) = startable(&app, &pool, "e").await;

    let (status, start_id, body) = post(&app, &format!("/v1/elections/{e}/start")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"attempt_no": 1, "state": "starting"}));
    let (status, _, body) = post(&app, &format!("/v1/elections/{e}/start")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "not_ready");

    set_state(&pool, attempt.into(), AttemptState::InProgress).await;
    let (status, _, body) = post(&app, &format!("/v1/elections/{e}/stop")).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the board is not open: {body}"
    );
    assert_eq!(state(&pool, attempt).await, "in_progress");
    set_state(&pool, attempt.into(), AttemptState::Starting).await;

    let (status, cancel_id, body) = post(&app, &format!("/v1/elections/{e}/cancel")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"attempt_no": 1, "state": "cancelled"}));
    assert_eq!(
        rows(&pool, attempt).await,
        [
            row("ready", "starting", "interface", None, Some(start_id)),
            row(
                "starting",
                "cancelled",
                "interface",
                Some("requested"),
                Some(cancel_id)
            ),
        ]
    );
    let (status, _, body) = post(&app, &format!("/v1/elections/{e}/stop")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "not_in_progress");
}

/// An unknown election is a 404 on all three, and without an operator key they are a 503.
#[sqlx::test(migrations = "db/migrations")]
async fn requests_on_no_election_or_without_an_operator_key(pool: PgPool) {
    let app = common::app_with_operator(pool.clone()).await;
    let none = Uuid::now_v7();
    for action in ["start", "stop", "cancel"] {
        let (status, _, _) = post(&app, &format!("/v1/elections/{none}/{action}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{action}");
    }
    let (e, _) = startable(&app, &pool, "e").await;
    let without = common::app(pool.clone());
    for action in ["start", "stop", "cancel"] {
        let (status, _, _) = post(&without, &format!("/v1/elections/{e}/{action}")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{action}");
    }
}

/// More concurrent start requests than the pool has connections, each on its own election, over a
/// pool of the production size with a short acquire timeout: every one answers 200 (the engine's
/// cap on concurrent transitions, `elections::transitions`), none waits for a connection it
/// cannot get.
#[sqlx::test(migrations = "db/migrations")]
async fn more_concurrent_starts_than_connections_all_finish(pool: PgPool) {
    let small = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let app = common::app_with_operator(small).await;
    let mut uris = Vec::new();
    for i in 0..=MAX_CONNECTIONS {
        let (e, _) = startable(&app, &pool, &format!("e{i}")).await;
        uris.push(format!("/v1/elections/{e}/start"));
    }
    let starts = join_all(uris.iter().map(|uri| post(&app, uri)));
    let answers = tokio::time::timeout(Duration::from_secs(20), starts)
        .await
        .expect("the starts finish");
    for (status, _, body) in answers {
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// Two concurrent start requests on one attempt (`ready → starting`): exactly one wins, the other
/// is a 409 `not_ready`, and there is one `state_transition` row.
#[sqlx::test(migrations = "db/migrations")]
async fn of_two_concurrent_requests_exactly_one_wins(pool: PgPool) {
    let app = common::app_with_operator(pool.clone()).await;
    for round in 0..8 {
        let (e, attempt) = startable(&app, &pool, &format!("e{round}")).await;
        let uri = format!("/v1/elections/{e}/start");
        let (a, b) = tokio::join!(post(&app, &uri), post(&app, &uri));
        let mut statuses = [a.0, b.0];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "round {round}"
        );
        let loser = if a.0 == StatusCode::CONFLICT {
            a.2
        } else {
            b.2
        };
        assert_eq!(loser["error"], "not_ready", "round {round}");
        assert_eq!(rows(&pool, attempt).await.len(), 1, "round {round}");
        assert_eq!(state(&pool, attempt).await, "starting");
    }
}
