//! Conformance tests, pending #37: the start of an attempt and what it freezes (eligibility §2–3,
//! ballot types §1.2, BA-15, BA-19), with the Proposed rules of `src/http/lifecycle.rs` and
//! `protocol::merkle::LeafEntry`: the start guard ([SM-25]), the cancel window (BA-15 point 4), the
//! freeze, the eligibility tree and proofs ([EL-10]), the leaf list ([DF-05]), *W* ([BT-10]), the
//! board's `initialize` ([DF-15]) and the eligibility-proof endpoint. Credentials are written to
//! `participant` directly, except where a test races a registration through the API. Needs
//! `DATABASE_URL` (a role that may `CREATE DATABASE`).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use alloy_primitives::{Address, B256, FixedBytes, hex};
use alloy_sol_types::SolValue;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{CORE_INSTANCE_ID, OPERATOR_KEY, TOKEN, app_with_operator, call, send};
use http_body_util::BodyExt;
use protocol::ballot::single_choice::SingleChoiceJson;
use protocol::ballot::{SingleChoice, min_tally_width};
use protocol::board::verify_log;
use protocol::board::{BoardEntry, Configuration, PublishedKeys, Transition, TransitionAction};
use protocol::credential::Credential;
use protocol::encoding::{BoardEntryKind, CredentialKind, Party, reg_msg};
use protocol::ids::AttemptId;
use protocol::merkle::{
    self, EligibilityProof, LeafEntry, MerkleTree, Role, decode_leaf_list, encode_leaf_list,
    verify_proof,
};
use rayshomar_core::bulletin::{BulletinBoard, DbBoard};
use rayshomar_core::secrets::{DevBackend, OperatorSigner, SecretBackend};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const CONFLICT: StatusCode = StatusCode::CONFLICT;
const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;
const UNAUTHORIZED: StatusCode = StatusCode::UNAUTHORIZED;

// ---- credentials ----

/// A test credential of each kind, from a seed.
#[derive(Clone, Copy, Debug)]
enum Key {
    P256(u8),
    Secp256k1(u8),
    Eoa(u8),
}

fn k256_key(seed: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}

impl Key {
    fn kind(self) -> CredentialKind {
        match self {
            Key::P256(_) => CredentialKind::P256,
            Key::Secp256k1(_) => CredentialKind::Secp256k1,
            Key::Eoa(_) => CredentialKind::Eoa,
        }
    }

    fn credential(self) -> Vec<u8> {
        match self {
            Key::P256(s) => p256::ecdsa::SigningKey::from_slice(&[s; 32])
                .unwrap()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()[1..]
                .to_vec(),
            Key::Secp256k1(s) | Key::Eoa(s) => Address::from_raw_public_key(
                &k256_key(s)
                    .verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()[1..],
            )
            .to_vec(),
        }
    }
}

fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::P256 => "p256",
        CredentialKind::Secp256k1 => "secp256k1",
        CredentialKind::Eoa => "eoa",
    }
}

fn kind_of(name: &str) -> CredentialKind {
    match name {
        "p256" => CredentialKind::P256,
        "secp256k1" => CredentialKind::Secp256k1,
        "eoa" => CredentialKind::Eoa,
        other => panic!("unknown kind {other}"),
    }
}

fn role_of(name: &str) -> Role {
    match name {
        "voter" => Role::Voter,
        "authority" => Role::Authority,
        other => panic!("unknown role {other}"),
    }
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    hex::decode(s.strip_prefix("0x").expect("0x prefix")).unwrap()
}

/// Writes `key` as the participant's credential, as a registration in Ready leaves it.
async fn set_credential(pool: &PgPool, e: &str, external_id: &str, role: &str, key: Key) {
    let done = sqlx::query(
        "UPDATE participant
         SET credential_kind = $4::text::credential_kind, credential = $5, pop = '\\x00',
             pop_attempt_no = 1, registered_via = 'token', registered_at = now()
         WHERE election_id = $1 AND external_id = $2 AND role = $3::text::participant_role",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .bind(external_id)
    .bind(role)
    .bind(kind_name(key.kind()))
    .bind(key.credential())
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1, "{external_id}");
}

/// A Main API registration of voter `external_id` with a secp256k1 key and its valid PoP for
/// attempt 1.
async fn register_voter(app: &Router, e: &str, external_id: &str, seed: u8) -> StatusCode {
    let key = Key::Secp256k1(seed);
    let election: Uuid = e.parse().unwrap();
    let msg = reg_msg(
        B256::from(CORE_INSTANCE_ID),
        FixedBytes::from(election.into_bytes()),
        1,
        external_id,
        key.kind().into(),
        &key.credential(),
    );
    let (mut sig, mut id) = k256_key(seed)
        .sign_prehash_recoverable(msg.as_slice())
        .unwrap();
    if let Some(low) = sig.normalize_s() {
        sig = low;
        id = k256::ecdsa::RecoveryId::new(!id.is_y_odd(), id.is_x_reduced());
    }
    let pop = [sig.to_bytes().as_slice(), &[27 + u8::from(id.is_y_odd())]].concat();
    let body = json!({
        "external_id": external_id,
        "role": "voter",
        "kind": "secp256k1",
        "credential": hex0x(&key.credential()),
        "pop": hex0x(&pop),
    });
    send(
        app,
        "POST",
        &format!("/v1/elections/{e}/registrations"),
        body,
    )
    .await
    .0
}

// ---- elections ----

/// An election in Ready with `threshold`, voters `v1`…`v4` and these authorities, none
/// registered; returns its ID.
async fn election(app: &Router, external_id: &str, threshold: i64, authorities: &[&str]) -> String {
    let (_, org) = send(
        app,
        "POST",
        "/v1/organizations",
        json!({"external_id": "o"}),
    )
    .await;
    let mut body = common::minimal(org["organization_id"].as_str().unwrap(), external_id);
    body["threshold"] = json!(threshold);
    let (status, created) = send(app, "POST", "/v1/elections", body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let e = created["election_id"].as_str().unwrap().to_owned();
    let participants: Vec<Value> = ["v1", "v2", "v3", "v4"]
        .map(|id| json!({"external_id": id, "role": "voter"}))
        .into_iter()
        .chain(
            authorities
                .iter()
                .map(|id| json!({"external_id": id, "role": "authority"})),
        )
        .collect();
    let uri = format!("/v1/elections/{e}/participants");
    let (status, body) = send(app, "POST", &uri, json!({ "participants": participants })).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    e
}

/// [`election`] with *t* = 2, authorities `a1` (P-256) and `a2` (secp256k1) registered, voters
/// `v1` (secp256k1), `v2` (EOA) and `v3` (P-256) registered and `v4` not: *n* = 3.
async fn ready(app: &Router, pool: &PgPool, external_id: &str) -> String {
    let e = election(app, external_id, 2, &["a1", "a2"]).await;
    set_credential(pool, &e, "a1", "authority", Key::P256(1)).await;
    set_credential(pool, &e, "a2", "authority", Key::Secp256k1(2)).await;
    set_credential(pool, &e, "v1", "voter", Key::Secp256k1(3)).await;
    set_credential(pool, &e, "v2", "voter", Key::Eoa(4)).await;
    set_credential(pool, &e, "v3", "voter", Key::P256(5)).await;
    e
}

async fn start(app: &Router, e: &str) -> (StatusCode, Value) {
    send(app, "POST", &format!("/v1/elections/{e}/start"), json!({})).await
}

/// Starts `e` and asserts it succeeded.
async fn started(app: &Router, e: &str) {
    let (status, body) = start(app, e).await;
    assert!(status.is_success(), "{status}: {body}");
}

async fn cancel(app: &Router, e: &str) -> (StatusCode, Value) {
    send(app, "POST", &format!("/v1/elections/{e}/cancel"), json!({})).await
}

async fn attempt(pool: &PgPool, e: &str) -> Uuid {
    sqlx::query_scalar("SELECT current_attempt_id FROM election WHERE id = $1")
        .bind(e.parse::<Uuid>().unwrap())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn state(pool: &PgPool, e: &str) -> String {
    sqlx::query_scalar(
        "SELECT a.state::text FROM election_attempt a
         JOIN election e ON a.id = e.current_attempt_id WHERE e.id = $1",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn set_state(pool: &PgPool, e: &str, state: &str) {
    sqlx::query(
        "UPDATE election_attempt SET state = $1::text::attempt_state
         WHERE id = (SELECT current_attempt_id FROM election WHERE id = $2)",
    )
    .bind(state)
    .bind(e.parse::<Uuid>().unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// The attempt's `state_transition` rows in order: from, to and actor.
async fn transitions(pool: &PgPool, attempt: Uuid) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT from_state::text, to_state::text, actor FROM state_transition
         WHERE attempt_id = $1 ORDER BY id",
    )
    .bind(attempt)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn transition(from: &str, to: &str) -> (String, String, String) {
    (from.into(), to.into(), "interface".into())
}

async fn count(pool: &PgPool, table: &str, attempt: Uuid) -> i64 {
    let sql = match table {
        "eligibility" => "SELECT count(*) FROM eligibility WHERE attempt_id = $1",
        "state_transition" => "SELECT count(*) FROM state_transition WHERE attempt_id = $1",
        "board_entry" => "SELECT count(*) FROM board_entry WHERE attempt_id = $1",
        other => panic!("no count for {other}"),
    };
    sqlx::query_scalar(sql)
        .bind(attempt)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// What Starting writes to the attempt.
#[derive(Debug, sqlx::FromRow)]
struct Frozen {
    eligibility_root: Option<Vec<u8>>,
    leaf_list_ref: Option<Value>,
    tally_width: Option<i16>,
}

async fn frozen(pool: &PgPool, attempt: Uuid) -> Frozen {
    sqlx::query_as(
        "SELECT eligibility_root, leaf_list_ref, tally_width FROM election_attempt WHERE id = $1",
    )
    .bind(attempt)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn root(pool: &PgPool, attempt: Uuid) -> B256 {
    B256::from_slice(
        &frozen(pool, attempt)
            .await
            .eligibility_root
            .expect("eligibility_root"),
    )
}

/// A refused start wrote nothing: the attempt is `ready` with no root, leaf list or *W*, no
/// `eligibility`, `state_transition` or board row, and no party index.
async fn assert_nothing_written(pool: &PgPool, e: &str) {
    let a = attempt(pool, e).await;
    assert_eq!(state(pool, e).await, "ready");
    let f = frozen(pool, a).await;
    assert!(
        f.eligibility_root.is_none() && f.leaf_list_ref.is_none() && f.tally_width.is_none(),
        "{f:?}"
    );
    for table in ["eligibility", "state_transition", "board_entry"] {
        assert_eq!(count(pool, table, a).await, 0, "{table}");
    }
    let indexed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM participant WHERE election_id = $1 AND party_index IS NOT NULL",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(indexed, 0);
}

/// One `eligibility` row with its participant's fields.
#[derive(Debug, sqlx::FromRow)]
struct Row {
    external_id: String,
    role: String,
    credential_kind: String,
    credential: Vec<u8>,
    weight: i64,
    party_index: Option<i16>,
    leaf: Vec<u8>,
    leaf_index: i32,
    proof: Vec<Vec<u8>>,
}

impl Row {
    fn role(&self) -> Role {
        role_of(&self.role)
    }

    fn kind(&self) -> CredentialKind {
        kind_of(&self.credential_kind)
    }

    fn leaf(&self) -> B256 {
        B256::from_slice(&self.leaf)
    }

    /// The leaf weight: the voter's weight, 0 for an authority.
    fn leaf_weight(&self) -> u64 {
        match self.role() {
            Role::Voter => self.weight as u64,
            Role::Authority => 0,
        }
    }
}

/// The attempt's `eligibility` rows in `leaf_index` order.
async fn rows(pool: &PgPool, attempt: Uuid) -> Vec<Row> {
    sqlx::query_as(
        "SELECT p.external_id, p.role::text AS role, p.credential_kind::text AS credential_kind,
                p.credential, p.weight, p.party_index, l.leaf, l.leaf_index, l.proof
         FROM eligibility l JOIN participant p ON p.id = l.participant_id
         WHERE l.attempt_id = $1 ORDER BY l.leaf_index",
    )
    .bind(attempt)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn names(rows: &[Row]) -> BTreeSet<(String, String)> {
    rows.iter()
        .map(|r| (r.external_id.clone(), r.role.clone()))
        .collect()
}

fn set(pairs: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    pairs
        .iter()
        .map(|(id, role)| (id.to_string(), role.to_string()))
        .collect()
}

/// The participants of `e` with a credential.
async fn registered(pool: &PgPool, e: &str) -> BTreeSet<(String, String)> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT external_id, role::text FROM participant
         WHERE election_id = $1 AND credential IS NOT NULL",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

// ---- the board ----

async fn operator() -> Arc<dyn OperatorSigner> {
    DevBackend::from_lookup(|name| (name == "OPERATOR_KEY").then(|| OPERATOR_KEY.to_owned()))
        .signer(&"env:OPERATOR_KEY".parse().unwrap())
        .await
        .unwrap()
}

async fn board(pool: &PgPool, attempt: Uuid) -> DbBoard {
    DbBoard::new(
        pool.clone(),
        operator().await,
        AttemptId::try_from(attempt).unwrap(),
    )
}

async fn log(pool: &PgPool, attempt: Uuid) -> Vec<BoardEntry> {
    board(pool, attempt).await.log(0).await.unwrap()
}

/// The payload of the board's first entry, a configuration.
async fn configuration(pool: &PgPool, attempt: Uuid) -> Configuration {
    let log = log(pool, attempt).await;
    let first = log.first().expect("a configuration entry");
    assert_eq!(first.kind, u8::from(BoardEntryKind::Configuration));
    Configuration::abi_decode(&first.payload).unwrap()
}

/// The action of the board's last entry, a transition.
async fn last_action(pool: &PgPool, attempt: Uuid) -> TransitionAction {
    let log = log(pool, attempt).await;
    let last = log.last().unwrap();
    assert_eq!(last.kind, u8::from(BoardEntryKind::Transition));
    let t = Transition::abi_decode(&last.payload).unwrap();
    TransitionAction::try_from(t.action).unwrap()
}

/// A GET with the Bearer `token` (if any): status, content type and raw body.
async fn get_bytes(
    app: &Router,
    uri: &str,
    token: Option<&str>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let mut req = Request::builder().uri(uri);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let content_type = res
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, content_type, bytes.to_vec())
}

// ---- the start guard ----

/// [SM-25] BA-19: while any authority has no credential, the start is a 409
/// `authorities_missing` whose message gives their number and no external ID, and nothing is
/// written; once all are registered it succeeds.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn start_is_refused_while_an_authority_has_no_credential(pool: PgPool) {
    const A: [&str; 3] = ["AUTH-SENTINEL-1", "AUTH-SENTINEL-2", "AUTH-SENTINEL-3"];
    let app = app_with_operator(pool.clone()).await;
    let e = election(&app, "e", 2, &A).await;
    for (i, v) in ["v1", "v2", "v3", "v4"].into_iter().enumerate() {
        set_credential(&pool, &e, v, "voter", Key::Secp256k1(10 + i as u8)).await;
    }
    set_credential(&pool, &e, A[0], "authority", Key::P256(20)).await;

    let (status, body) = start(&app, &e).await;
    assert_eq!(status, CONFLICT, "{body}");
    assert_eq!(body["error"], "authorities_missing", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(
        message
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n == "2"),
        "the missing count: {message}"
    );
    assert!(!body.to_string().contains("AUTH-SENTINEL"), "{body}");
    assert_nothing_written(&pool, &e).await;

    set_credential(&pool, &e, A[1], "authority", Key::Secp256k1(21)).await;
    let (status, _) = start(&app, &e).await;
    assert_eq!(status, CONFLICT);
    assert_nothing_written(&pool, &e).await;

    set_credential(&pool, &e, A[2], "authority", Key::P256(22)).await;
    started(&app, &e).await;
    assert_eq!(state(&pool, &e).await, "starting");
}

/// BA-19: a start with *t* above *n* (the authorities plus Core-API) is a 409 and writes
/// nothing; with *t* = *n* it succeeds.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn start_is_refused_when_t_exceeds_n(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = election(&app, "e", 4, &["a1", "a2"]).await;
    set_credential(&pool, &e, "a1", "authority", Key::P256(1)).await;
    set_credential(&pool, &e, "a2", "authority", Key::Secp256k1(2)).await;
    set_credential(&pool, &e, "v1", "voter", Key::Eoa(3)).await;

    let (status, body) = start(&app, &e).await;
    assert_eq!(status, CONFLICT, "{body}");
    assert_nothing_written(&pool, &e).await;

    let (status, body) = send(
        &app,
        "PATCH",
        &format!("/v1/elections/{e}"),
        json!({"threshold": 3}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    started(&app, &e).await;
    assert_eq!(configuration(&pool, attempt(&pool, &e).await).await.t, 3);
}

// ---- the cancel window ----

/// BA-15 point 4: a cancel is accepted in `ready`, `starting` and `in_progress`, each with its
/// `state_transition` row; after `initialize` it appends the board's `cancel` transition.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn cancel_is_accepted_in_ready_starting_and_in_progress(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;

    let e = ready(&app, &pool, "ready").await;
    let a = attempt(&pool, &e).await;
    let (status, body) = cancel(&app, &e).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(state(&pool, &e).await, "cancelled");
    assert_eq!(
        transitions(&pool, a).await,
        [transition("ready", "cancelled")]
    );
    assert_eq!(count(&pool, "board_entry", a).await, 0);

    let e = ready(&app, &pool, "starting").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    let (status, body) = cancel(&app, &e).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(state(&pool, &e).await, "cancelled");
    assert_eq!(
        transitions(&pool, a).await,
        [
            transition("ready", "starting"),
            transition("starting", "cancelled")
        ]
    );
    assert_eq!(last_action(&pool, a).await, TransitionAction::Cancel);
    let operator = operator().await.address();
    verify_log(&log(&pool, a).await, operator).unwrap();

    let e = ready(&app, &pool, "in_progress").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    let b = board(&pool, a).await;
    b.publish_keys(PublishedKeys::default()).await.unwrap();
    b.unlock().await.unwrap();
    set_state(&pool, &e, "in_progress").await;
    let (status, body) = cancel(&app, &e).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(state(&pool, &e).await, "cancelled");
    assert_eq!(
        transitions(&pool, a).await.last(),
        Some(&transition("in_progress", "cancelled"))
    );
    assert_eq!(last_action(&pool, a).await, TransitionAction::Cancel);
}

/// BA-15 point 4: in `stopped`, `finishing` and every terminal state a cancel is a 409, and the
/// state, the `state_transition` rows and the board stay as they were.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn cancel_is_refused_from_stopped_on(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    for s in ["stopped", "finishing", "finished", "cancelled", "failed"] {
        let e = election(&app, s, 2, &["a1", "a2"]).await;
        let a = attempt(&pool, &e).await;
        set_state(&pool, &e, s).await;
        let (status, body) = cancel(&app, &e).await;
        assert_eq!(status, CONFLICT, "{s}: {body}");
        assert_eq!(state(&pool, &e).await, s);
        assert_eq!(count(&pool, "state_transition", a).await, 0, "{s}");
        assert_eq!(count(&pool, "board_entry", a).await, 0, "{s}");
    }
}

// ---- the freeze ----

/// Eligibility §2–3: after the start exactly the participants with a credential have an
/// `eligibility` row, the unregistered voter none; adding or removing participants, issuing a
/// token and registering are then 409s that change nothing.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn the_freeze_includes_exactly_the_registered_participants(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    let included = set(&[
        ("v1", "voter"),
        ("v2", "voter"),
        ("v3", "voter"),
        ("a1", "authority"),
        ("a2", "authority"),
    ]);
    assert_eq!(names(&rows(&pool, a).await), included);

    let add = json!({"participants": [{"external_id": "v5", "role": "voter"}]});
    let remove = json!({"participants": [{"external_id": "v1", "role": "voter"}]});
    let token = json!({"external_id": "v4", "role": "voter"});
    for (uri, body) in [
        (format!("/v1/elections/{e}/participants"), add),
        (format!("/v1/elections/{e}/participants/remove"), remove),
        (format!("/v1/elections/{e}/registration-tokens"), token),
    ] {
        let (status, body) = send(&app, "POST", &uri, body).await;
        assert_eq!(status, CONFLICT, "{uri}: {body}");
    }
    assert_eq!(register_voter(&app, &e, "v4", 30).await, CONFLICT);
    assert_eq!(registered(&pool, &e).await, included);
    assert_eq!(names(&rows(&pool, a).await), included);
}

/// Eligibility §2–3: a registration racing the start is either in the tree or refused (409 and
/// no credential), never accepted and left out.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn a_registration_racing_the_start_is_in_the_tree_or_refused(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    for i in 0..4 {
        let e = ready(&app, &pool, &format!("e{i}")).await;
        let a = attempt(&pool, &e).await;
        let ((status, body), registration) =
            tokio::join!(start(&app, &e), register_voter(&app, &e, "v4", 40));
        assert!(status.is_success(), "{status}: {body}");
        let in_tree = names(&rows(&pool, a).await).contains(&("v4".into(), "voter".into()));
        match registration {
            StatusCode::CREATED => assert!(in_tree, "round {i}: accepted and left out"),
            CONFLICT => assert!(!in_tree, "round {i}: refused but in the tree"),
            other => panic!("round {i}: {other}"),
        }
        assert_eq!(registered(&pool, &e).await, names(&rows(&pool, a).await));
    }
}

// ---- the tree ----

/// [EL-10] [DF-17] Every row's leaf is `merkle::leaf(role, kind, credential, weight)` (authorities
/// weight 0), its `leaf_index` the position in the sorted leaf list, and its proof verifies
/// against `eligibility_root`, the root of the tree over all rows' leaves.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn every_proof_verifies_against_the_root(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    let root = root(&pool, a).await;
    let rows = rows(&pool, a).await;
    assert_eq!(rows.len(), 5);

    let mut sorted: Vec<B256> = rows.iter().map(Row::leaf).collect();
    sorted.sort();
    for r in &rows {
        let expected = merkle::leaf(r.role(), r.kind(), &r.credential, r.leaf_weight());
        assert_eq!(r.leaf(), expected, "{}", r.external_id);
        assert_eq!(
            r.leaf_index as usize,
            sorted.binary_search(&r.leaf()).unwrap()
        );
        let proof: Vec<B256> = r.proof.iter().map(|p| B256::from_slice(p)).collect();
        assert!(verify_proof(root, r.leaf(), &proof), "{}", r.external_id);
    }
    assert_eq!(MerkleTree::new(&sorted).unwrap().root(), root);
}

// ---- the leaf list ----

/// [DF-05] [EL-10] The served leaf list (Bearer required, `application/octet-stream`) matches the
/// configuration's BlobRef, which `leaf_list_ref` holds; decoded, its entries are the rows in
/// `leaf_index` order, rebuild the root, and give `voterCount` and `authorityCount`.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn the_leaf_list_matches_its_blobref_and_rebuilds_the_root(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    let uri = format!("/v1/attempts/{a}/leaf-list");
    let (status, _, _) = get_bytes(&app, &uri, None).await;
    assert_eq!(status, UNAUTHORIZED);
    let (status, content_type, bytes) = get_bytes(&app, &uri, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("application/octet-stream"));

    let eligibility = configuration(&pool, a).await.eligibility;
    let blob = &eligibility.leafList;
    assert!(blob.matches(&bytes), "[DF-05]");
    assert_eq!(blob.strategy, 1, "the election's calldata strategy");
    assert_eq!(blob.uri, "");
    let stored = frozen(&pool, a).await.leaf_list_ref.expect("leaf_list_ref");
    assert_eq!(stored["strategy"], 1);
    assert_eq!(stored["hash"], hex0x(blob.hash.as_slice()));
    assert_eq!(stored["size"], blob.size);
    assert_eq!(stored["uri"], "");

    let entries = decode_leaf_list(&bytes).unwrap();
    assert_eq!(encode_leaf_list(&entries), bytes);
    let rows = rows(&pool, a).await;
    let expected: Vec<LeafEntry> = rows
        .iter()
        .map(|r| LeafEntry {
            role: r.role().into(),
            kind: r.kind().into(),
            credential: r.credential.clone().into(),
            weight: r.leaf_weight(),
        })
        .collect();
    assert_eq!(entries, expected);
    let leaves: Vec<B256> = entries
        .iter()
        .map(|l| {
            let kind = CredentialKind::try_from(l.kind).unwrap();
            merkle::leaf(
                Role::try_from(l.role).unwrap(),
                kind,
                &l.credential,
                l.weight,
            )
        })
        .collect();
    assert!(leaves.windows(2).all(|w| w[0] < w[1]), "sorted by leaf");
    let rebuilt = MerkleTree::new(&leaves).unwrap().root();
    assert_eq!(rebuilt, eligibility.root);
    assert_eq!(rebuilt, root(&pool, a).await);
    let voters = entries.iter().filter(|l| l.role == 1).count();
    assert_eq!(eligibility.voterCount as usize, voters);
    assert_eq!(voters, 3);
    assert_eq!(eligibility.authorityCount, 2);
}

/// The leaf-list bytes are `abi.encode(LeafEntry[])` (Proposed) and decode back; bytes that are
/// not, or whose entries are not sorted by leaf, are refused.
#[test]
#[ignore = "pending #37"]
fn the_leaf_list_round_trips() {
    let mut entries: Vec<LeafEntry> = [Key::Secp256k1(1), Key::Eoa(2), Key::P256(3)]
        .into_iter()
        .map(|k| LeafEntry {
            role: Role::Voter.into(),
            kind: k.kind().into(),
            credential: k.credential().into(),
            weight: 1,
        })
        .collect();
    let leaf = |l: &LeafEntry| {
        let kind = CredentialKind::try_from(l.kind).unwrap();
        merkle::leaf(
            Role::try_from(l.role).unwrap(),
            kind,
            &l.credential,
            l.weight,
        )
    };
    entries.sort_by_key(leaf);
    let bytes = encode_leaf_list(&entries);
    assert_eq!(bytes, entries.abi_encode());
    assert_eq!(decode_leaf_list(&bytes).unwrap(), entries);

    let mut trailing = bytes.clone();
    trailing.push(0);
    entries.swap(0, 1);
    for bad in [trailing, entries.abi_encode(), vec![1, 2, 3]] {
        assert_eq!(
            decode_leaf_list(&bad),
            Err(protocol::Error::InvalidLeafList)
        );
    }
}

// ---- W ----

/// [BT-10] [BT-11] The configuration's `tallyWidth` and `election_attempt.tally_width` are
/// `min_tally_width(N voter leaves, weight_max, value_max)`.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn the_tally_width_is_the_minimum_for_the_voter_leaves(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;

    let params: Value = sqlx::query_scalar("SELECT ballot_params FROM election WHERE id = $1")
        .bind(e.parse::<Uuid>().unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    let json: SingleChoiceJson = serde_json::from_value(params).unwrap();
    let value_max = SingleChoice::try_from(json).unwrap().value_max();
    let rows = rows(&pool, a).await;
    let voters: Vec<&Row> = rows.iter().filter(|r| r.role() == Role::Voter).collect();
    let weight_max = voters.iter().map(|r| r.leaf_weight()).max().unwrap();
    let w = min_tally_width(voters.len() as u64, weight_max, value_max).unwrap();

    assert_eq!(
        configuration(&pool, a).await.config.tallyWidth as u16,
        w,
        "[BT-10]"
    );
    assert_eq!(frozen(&pool, a).await.tally_width, Some(w as i16));
}

/// [BT-10] A start whose *W* needs more than 64 bits (voter weights of `i64::MAX`, so
/// `N · weight_max` overflows) is refused and writes nothing.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn a_start_whose_tally_width_cannot_be_represented_is_refused(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    sqlx::query("UPDATE participant SET weight = $2 WHERE election_id = $1 AND role = 'voter'")
        .bind(e.parse::<Uuid>().unwrap())
        .bind(i64::MAX)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = start(&app, &e).await;
    assert!(status.is_client_error(), "{status}: {body}");
    assert_nothing_written(&pool, &e).await;
}

// ---- initialize ----

/// [DF-15] [DF-14] The start writes one `state_transition` row (`ready → starting`, actor
/// `interface`) and the board's first entry: the configuration with the eligibility root, the
/// authorities in ascending leaf order (party indexes 1 … n−1 in `participant.party_index`),
/// Core-API last with leaf zero, *t*, Core's operator and `testElection = true`. A second start
/// is a 409 that adds nothing.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn the_start_initializes_the_board(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    started(&app, &e).await;
    assert_eq!(state(&pool, &e).await, "starting");
    assert_eq!(
        transitions(&pool, a).await,
        [transition("ready", "starting")]
    );

    let operator = operator().await.address();
    let log = log(&pool, a).await;
    verify_log(&log, operator).unwrap();
    let config = configuration(&pool, a).await;
    assert_eq!(config.eligibility.root, root(&pool, a).await);
    assert_eq!(config.t, 2);
    assert!(config.testElection, "[DF-15]");
    assert_eq!(config.config.coreOperator, operator);

    let authorities: Vec<Row> = rows(&pool, a)
        .await
        .into_iter()
        .filter(|r| r.role() == Role::Authority)
        .collect();
    let mut parties: Vec<Party> = authorities
        .iter()
        .map(|r| Party {
            leaf: r.leaf(),
            kind: r.kind().into(),
            credential: r.credential.clone().into(),
        })
        .collect();
    parties.push(Party {
        leaf: B256::ZERO,
        kind: CredentialKind::Secp256k1.into(),
        credential: operator.to_vec().into(),
    });
    assert_eq!(config.parties, parties);
    for (i, r) in authorities.iter().enumerate() {
        assert_eq!(r.party_index, Some(i as i16 + 1), "{}", r.external_id);
    }
    let voters_indexed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM participant
         WHERE election_id = $1 AND role = 'voter' AND party_index IS NOT NULL",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(voters_indexed, 0);

    let (status, body) = start(&app, &e).await;
    assert_eq!(status, CONFLICT, "{body}");
    assert_eq!(transitions(&pool, a).await.len(), 1);
    assert_eq!(self::log(&pool, a).await, log);
}

// ---- the eligibility-proof endpoint ----

async fn proof(app: &Router, e: &str, external_id: &str, role: &str) -> (StatusCode, Value) {
    let uri = format!("/v1/elections/{e}/eligibility-proof");
    send(
        app,
        "POST",
        &uri,
        json!({"external_id": external_id, "role": role}),
    )
    .await
}

/// [EL-10] The proof endpoint is a 409 while `ready`; after the start it needs the Bearer token,
/// is one identical 404 for an unknown participant and one outside the tree, and returns for each
/// included participant an `EligibilityProof` of their row that verifies against the root.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #37"]
async fn the_eligibility_proof_endpoint(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = ready(&app, &pool, "e").await;
    let a = attempt(&pool, &e).await;
    assert_eq!(proof(&app, &e, "v1", "voter").await.0, CONFLICT);
    started(&app, &e).await;
    let root = root(&pool, a).await;

    let uri = format!("/v1/elections/{e}/eligibility-proof");
    let body = json!({"external_id": "v1", "role": "voter"});
    let (status, _) = call(&app, "POST", &uri, None, Some(&body)).await;
    assert_eq!(status, UNAUTHORIZED);

    let unknown = proof(&app, &e, "nobody", "voter").await;
    assert_eq!(unknown.0, NOT_FOUND, "{}", unknown.1);
    for (id, role) in [("v4", "voter"), ("a1", "voter"), ("v1", "authority")] {
        assert_eq!(proof(&app, &e, id, role).await, unknown, "{id} {role}");
    }

    for r in rows(&pool, a).await {
        let (status, body) = proof(&app, &e, &r.external_id, &r.role).await;
        assert_eq!(status, StatusCode::OK, "{}: {body}", r.external_id);
        let kind = kind_of(body["kind"].as_str().unwrap());
        let p = EligibilityProof {
            role: role_of(body["role"].as_str().unwrap()),
            credential: Credential::new(kind, &unhex(&body["credential"])).unwrap(),
            weight: body["weight"].as_u64().unwrap(),
            leaf: B256::from_slice(&unhex(&body["leaf"])),
            merkle_proof: body["merkle_proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| B256::from_slice(&unhex(s)))
                .collect(),
        };
        assert_eq!(p.leaf, r.leaf(), "{}", r.external_id);
        assert_eq!(p.weight, r.leaf_weight());
        assert!(p.verify(root), "{}", r.external_id);
    }
}
