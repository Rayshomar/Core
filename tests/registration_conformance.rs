//! Conformance tests, pending #36: one-time registration tokens and credential registration in
//! Ready (eligibility §1–2, BA-08, BA-18 point 2), with the Proposed rules of
//! `rayshomar_core::registration`. The PoPs are signed here with `k256` and `p256` over
//! `protocol::encoding::reg_msg`, never by code under test. Needs `DATABASE_URL` (a role that may
//! `CREATE DATABASE`).

mod common;

use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, FixedBytes, U256, hex};
use alloy_sol_types::{SolType, sol_data};
use axum::Router;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{CORE_INSTANCE_ID, VERIFIER, app_with_operator, call, fetch, send};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use protocol::credential::Credential;
use protocol::encoding::{CredentialKind, reg_msg};
use protocol::signature::eth_signed_message_hash;
use rayshomar_core::registration::{
    DEFAULT_TOKEN_TTL_SECS, InterfaceRegistration, IssueToken, IssuedToken, MAX_TOKEN_TTL_SECS,
    RegistrationToken, TokenContext, TokenRegistration, TokenRequest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const CREATED: StatusCode = StatusCode::CREATED;
const OK: StatusCode = StatusCode::OK;
const UNAUTHORIZED: StatusCode = StatusCode::UNAUTHORIZED;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const UNPROCESSABLE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

// ---- keys and proofs of possession, made by the tests ----

/// A test key and the form its PoP takes.
#[derive(Clone, Copy, Debug)]
enum Key {
    /// Kind 1, PoP raw `r‖s` over `reg_msg`.
    P256(u8),
    /// Kind 1, PoP a WebAuthn assertion with `reg_msg` as the challenge ([EL-15]).
    WebAuthn(u8),
    /// Kind 2, PoP over `reg_msg`.
    Secp256k1(u8),
    /// Kind 3, PoP EIP-191 `personal_sign` of `reg_msg`.
    Eoa(u8),
}

fn k256_key(seed: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn p256_key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
}

/// `r‖s‖v` with low `s` and `v` 27 or 28, as `ECDSA.tryRecover` accepts it.
fn sign_k256(seed: u8, hash: B256) -> Vec<u8> {
    let (mut sig, mut id) = k256_key(seed)
        .sign_prehash_recoverable(hash.as_slice())
        .unwrap();
    if let Some(low) = sig.normalize_s() {
        sig = low;
        id = k256::ecdsa::RecoveryId::new(!id.is_y_odd(), id.is_x_reduced());
    }
    [sig.to_bytes().as_slice(), &[27 + u8::from(id.is_y_odd())]].concat()
}

/// Raw P-256 `r‖s` with low `s`, as `P256.verify` accepts it.
fn sign_p256(seed: u8, digest: &[u8]) -> [u8; 64] {
    let sig: p256::ecdsa::Signature = p256_key(seed).sign_prehash(digest).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    sig.to_bytes().as_slice().try_into().unwrap()
}

/// A WebAuthn assertion over `hash`, built as `contracts/script/SignatureVectors.s.sol` does: UP
/// and UV set, type `webauthn.get`, the challenge of `hash`, ABI-encoded as OpenZeppelin's
/// `WebAuthn.WebAuthnAuth` ([DF-21]).
fn webauthn(seed: u8, hash: B256) -> Vec<u8> {
    let head = r#"{"type":"webauthn.get","#;
    let client_data = format!(
        r#"{head}"challenge":"{}","origin":"https://vote.rayshomar.example","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(hash)
    );
    let authenticator_data = [
        Sha256::digest(b"vote.rayshomar.example").as_slice(),
        &[0x05],
        &1u32.to_be_bytes(),
    ]
    .concat();
    let digest = Sha256::new()
        .chain_update(&authenticator_data)
        .chain_update(Sha256::digest(client_data.as_bytes()))
        .finalize();
    let rs = sign_p256(seed, &digest);
    <(
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<32>,
        sol_data::Uint<256>,
        sol_data::Uint<256>,
        sol_data::Bytes,
        sol_data::String,
    )>::abi_encode_params(&(
        B256::from_slice(&rs[..32]),
        B256::from_slice(&rs[32..]),
        U256::from(head.len()),
        U256::from(1),
        authenticator_data,
        client_data,
    ))
}

impl Key {
    fn kind(self) -> CredentialKind {
        match self {
            Key::P256(_) | Key::WebAuthn(_) => CredentialKind::P256,
            Key::Secp256k1(_) => CredentialKind::Secp256k1,
            Key::Eoa(_) => CredentialKind::Eoa,
        }
    }

    /// The `kind` of a request.
    fn kind_name(self) -> &'static str {
        match self.kind() {
            CredentialKind::P256 => "p256",
            CredentialKind::Secp256k1 => "secp256k1",
            CredentialKind::Eoa => "eoa",
        }
    }

    /// The credential value: P-256 `x‖y`, or the address of the secp256k1 key.
    fn credential(self) -> Vec<u8> {
        match self {
            Key::P256(s) | Key::WebAuthn(s) => p256_key(s)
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

    /// The PoP over `msg`.
    fn sign(self, msg: B256) -> Vec<u8> {
        match self {
            Key::P256(s) => sign_p256(s, msg.as_slice()).to_vec(),
            Key::WebAuthn(s) => webauthn(s, msg),
            Key::Secp256k1(s) => sign_k256(s, msg),
            Key::Eoa(s) => sign_k256(s, eth_signed_message_hash(msg)),
        }
    }
}

/// The fields of `reg_msg` but the kind and the credential.
#[derive(Clone)]
struct Binding {
    election: String,
    attempt_no: u32,
    external_id: String,
}

fn binding(election: &str, attempt_no: u32, external_id: &str) -> Binding {
    Binding {
        election: election.to_owned(),
        attempt_no,
        external_id: external_id.to_owned(),
    }
}

/// `reg_msg` of `b` for `kind` and `credential` (eligibility §2).
fn message(b: &Binding, kind: CredentialKind, credential: &[u8]) -> B256 {
    let election: Uuid = b.election.parse().unwrap();
    reg_msg(
        B256::from(CORE_INSTANCE_ID),
        FixedBytes::from(election.into_bytes()),
        b.attempt_no,
        &b.external_id,
        kind.into(),
        credential,
    )
}

/// `key`'s valid PoP for `b`.
fn pop(key: Key, b: &Binding) -> Vec<u8> {
    key.sign(message(b, key.kind(), &key.credential()))
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// The harness signs what `protocol` accepts, so a refused registration is Core-API's verdict.
#[test]
fn the_test_pops_are_valid() {
    let b = binding("019a0000-0000-7000-8000-000000000001", 1, "v1");
    for key in [
        Key::P256(3),
        Key::WebAuthn(4),
        Key::Secp256k1(5),
        Key::Eoa(6),
    ] {
        let credential = Credential::new(key.kind(), &key.credential()).unwrap();
        let msg = message(&b, key.kind(), &key.credential());
        assert!(credential.verify_pop(msg, &pop(key, &b)), "{key:?}");
        let other = binding(&b.election, 2, "v1");
        assert!(!credential.verify_pop(msg, &pop(key, &other)), "{key:?}");
    }
}

// ---- the API ----

/// A second verifier, so the election passes the guards.
const VERIFIER_2: &str = "0x00000000000000000000000000000000000000b2";

/// An election in Ready with voters `v1`…`v4` and authorities `a1`, `a2`; returns its ID.
async fn election(app: &Router, external_id: &str) -> String {
    let (_, org) = send(
        app,
        "POST",
        "/v1/organizations",
        json!({"external_id": "o"}),
    )
    .await;
    let mut body = common::minimal(org["organization_id"].as_str().unwrap(), external_id);
    body["verifier_set"] = json!([VERIFIER, VERIFIER_2]);
    let (status, created) = send(app, "POST", "/v1/elections", body).await;
    assert_eq!(status, CREATED, "{created}");
    let e = created["election_id"].as_str().unwrap().to_owned();
    let participants: Vec<Value> = ["v1", "v2", "v3", "v4"]
        .map(|id| json!({"external_id": id, "role": "voter"}))
        .into_iter()
        .chain(["a1", "a2"].map(|id| json!({"external_id": id, "role": "authority"})))
        .collect();
    let uri = format!("/v1/elections/{e}/participants");
    let (status, body) = send(app, "POST", &uri, json!({ "participants": participants })).await;
    assert_eq!(status, CREATED, "{body}");
    e
}

async fn setup(pool: &PgPool) -> (Router, String) {
    let app = app_with_operator(pool.clone()).await;
    let e = election(&app, "e").await;
    (app, e)
}

async fn issue_with(app: &Router, e: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/v1/elections/{e}/registration-tokens");
    send(app, "POST", &uri, body).await
}

async fn issue(app: &Router, e: &str, external_id: &str, role: &str) -> (StatusCode, Value) {
    issue_with(app, e, json!({"external_id": external_id, "role": role})).await
}

/// A fresh token of the participant.
async fn token(app: &Router, e: &str, external_id: &str, role: &str) -> String {
    let (status, body) = issue(app, e, external_id, role).await;
    assert_eq!(status, CREATED, "{body}");
    body["token"].as_str().unwrap().to_owned()
}

/// Main API registration of `key` for the participant, with `pop`.
async fn register_with(
    app: &Router,
    e: &str,
    external_id: &str,
    role: &str,
    key: Key,
    pop: &[u8],
) -> (StatusCode, Value) {
    let body = json!({
        "external_id": external_id,
        "role": role,
        "kind": key.kind_name(),
        "credential": hex0x(&key.credential()),
        "pop": hex0x(pop),
    });
    send(
        app,
        "POST",
        &format!("/v1/elections/{e}/registrations"),
        body,
    )
    .await
}

/// Main API registration of `key` for the participant, with a valid PoP for attempt 1.
async fn register(
    app: &Router,
    e: &str,
    external_id: &str,
    role: &str,
    key: Key,
) -> (StatusCode, Value) {
    let pop = pop(key, &binding(e, 1, external_id));
    register_with(app, e, external_id, role, key, &pop).await
}

/// Token registration of `key` with `pop`; no Bearer token.
async fn redeem_with(app: &Router, token: &str, key: Key, pop: &[u8]) -> (StatusCode, Value) {
    let body = json!({
        "token": token,
        "kind": key.kind_name(),
        "credential": hex0x(&key.credential()),
        "pop": hex0x(pop),
    });
    call(app, "POST", "/v1/registration", None, Some(&body)).await
}

/// Token registration of `key` with a valid PoP for `b`.
async fn redeem(app: &Router, token: &str, key: Key, b: &Binding) -> (StatusCode, Value) {
    redeem_with(app, token, key, &pop(key, b)).await
}

/// `POST /v1/registration/context`; no Bearer token.
async fn context(app: &Router, token: &str) -> (StatusCode, Value) {
    let body = json!({ "token": token });
    call(app, "POST", "/v1/registration/context", None, Some(&body)).await
}

async fn progress(app: &Router, e: &str) -> Value {
    let (status, body) = fetch(app, &format!("/v1/elections/{e}/registration-progress")).await;
    assert_eq!(status, OK, "{body}");
    body
}

fn counts(voters: (i64, i64), authorities: (i64, i64)) -> Value {
    json!({
        "voters": {"listed": voters.0, "registered": voters.1},
        "authorities": {"listed": authorities.0, "registered": authorities.1},
    })
}

/// A participant's registration columns.
#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Row {
    credential_kind: Option<String>,
    credential: Option<Vec<u8>>,
    pop: Option<Vec<u8>>,
    pop_attempt_no: Option<i32>,
    registered_via: Option<String>,
    registered: bool,
}

async fn row(pool: &PgPool, e: &str, external_id: &str, role: &str) -> Row {
    sqlx::query_as(
        "SELECT credential_kind::text AS credential_kind, credential, pop, pop_attempt_no,
                registered_via::text AS registered_via, registered_at IS NOT NULL AS registered
         FROM participant
         WHERE election_id = $1 AND external_id = $2 AND role = $3::text::participant_role",
    )
    .bind(e.parse::<Uuid>().unwrap())
    .bind(external_id)
    .bind(role)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn unregistered() -> Row {
    Row {
        credential_kind: None,
        credential: None,
        pop: None,
        pop_attempt_no: None,
        registered_via: None,
        registered: false,
    }
}

/// The row `key` registered with `pop` for `attempt_no` through `via`.
fn registered(key: Key, pop: Vec<u8>, attempt_no: i32, via: &str) -> Row {
    Row {
        credential_kind: Some(key.kind_name().into()),
        credential: Some(key.credential()),
        pop: Some(pop),
        pop_attempt_no: Some(attempt_no),
        registered_via: Some(via.into()),
        registered: true,
    }
}

/// How many tokens are used.
async fn used_tokens(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM registration_token WHERE used_at IS NOT NULL")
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

/// Cancels attempt 1 and makes a new attempt 2 in Ready the current one, as a re-run does.
async fn second_attempt(pool: &PgPool, e: &str) {
    set_state(pool, e, "cancelled").await;
    let election: Uuid = e.parse().unwrap();
    let attempt = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO election_attempt (id, election_id, attempt_no, state)
         VALUES ($1, $2, 2, 'ready')",
    )
    .bind(attempt)
    .bind(election)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE election SET current_attempt_id = $2 WHERE id = $1")
        .bind(election)
        .bind(attempt)
        .execute(pool)
        .await
        .unwrap();
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Asserts that `expires_at` is `ttl` seconds from now, within a minute.
fn assert_expires_in(body: &Value, ttl: i64) {
    let expires_at = body["expires_at"].as_i64().unwrap();
    assert!((expires_at - now() - ttl).abs() < 60, "{body}");
}

// ---- tokens ----

/// Proposed rule (BA-18 point 2): a token is 32 random bytes, `0x` and 64 lowercase hex digits,
/// returned once with `expires_at` 7 days ahead; the DB holds only its 32-byte SHA-256, never the
/// token.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_token_is_stored_only_as_its_hash(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let (status, body) = issue(&app, &e, "v1", "voter").await;
    assert_eq!(status, CREATED, "{body}");
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["expires_at", "token"]);
    assert_expires_in(&body, DEFAULT_TOKEN_TTL_SECS);
    let token = body["token"].as_str().unwrap();
    let digits = token.strip_prefix("0x").expect("0x prefix");
    assert_eq!(digits.len(), 64);
    assert!(
        digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let raw = hex::decode(digits).unwrap();

    let (hash, row): (Vec<u8>, String) =
        sqlx::query_as("SELECT token_hash, row_to_json(t)::text FROM registration_token t")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hash, Sha256::digest(&raw).to_vec());
    assert!(!row.contains(digits), "{row}");
    let stored_raw: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM registration_token WHERE position($1 IN token_hash) > 0)",
    )
    .bind(&raw)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!stored_raw);

    // Two tokens are never the same.
    assert_ne!(token, self::token(&app, &e, "v1", "voter").await);
}

/// Proposed rule: `ttl_secs` is 1 to 30 days; the response's `expires_at` follows it.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_token_lives_at_most_thirty_days(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    for ttl in [0, -1, MAX_TOKEN_TTL_SECS + 1] {
        let body = json!({"external_id": "v1", "role": "voter", "ttl_secs": ttl});
        let (status, body) = issue_with(&app, &e, body).await;
        assert_eq!(status, UNPROCESSABLE, "{ttl}: {body}");
    }
    for ttl in [1, 3600, MAX_TOKEN_TTL_SECS] {
        let body = json!({"external_id": "v1", "role": "voter", "ttl_secs": ttl});
        let (status, body) = issue_with(&app, &e, body).await;
        assert_eq!(status, CREATED, "{ttl}: {body}");
        assert_expires_in(&body, ttl);
    }
}

/// Proposed rule: tokens are issued only while the attempt is in Ready and only for a
/// participant without a credential (409; replacement is #59); an unknown participant is a 404.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn tokens_only_in_ready_for_unregistered_participants(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    assert_eq!(
        issue(&app, &e, "nobody", "voter").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        issue(&app, &e, "a1", "voter").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        register(&app, &e, "v1", "voter", Key::Secp256k1(7)).await.0,
        CREATED
    );
    assert_eq!(issue(&app, &e, "v1", "voter").await.0, CONFLICT);
    set_state(&pool, &e, "starting").await;
    assert_eq!(issue(&app, &e, "v2", "voter").await.0, CONFLICT);
}

/// Proposed rule (BA-18 point 2): a used token, an expired token, a removed participant's token,
/// a random token and a malformed one are one identical 401, on the context and the registration
/// call alike.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn bad_tokens_are_one_identical_401(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let used = token(&app, &e, "v1", "voter").await;
    let key = Key::Secp256k1(8);
    assert_eq!(
        redeem(&app, &used, key, &binding(&e, 1, "v1")).await.0,
        CREATED
    );

    let expired = token(&app, &e, "v2", "voter").await;
    sqlx::query(
        "UPDATE registration_token SET expires_at = now() - interval '1 second'
         WHERE used_at IS NULL",
    )
    .execute(&pool)
    .await
    .unwrap();

    let removed = token(&app, &e, "v3", "voter").await;
    let uri = format!("/v1/elections/{e}/participants/remove");
    let body = json!({"participants": [{"external_id": "v3", "role": "voter"}]});
    assert_eq!(send(&app, "POST", &uri, body).await.0, OK);

    let random = hex0x(&[0x42; 32]);
    let malformed = "not-a-token".to_owned();

    let mut answers = Vec::new();
    for t in [&used, &expired, &removed, &random, &malformed] {
        answers.push(context(&app, t).await);
        answers.push(redeem(&app, t, Key::Secp256k1(9), &binding(&e, 1, "v4")).await);
    }
    let first = answers[0].clone();
    assert_eq!(first.0, UNAUTHORIZED, "{}", first.1);
    for a in &answers {
        assert_eq!(a, &first);
    }
    assert_eq!(row(&pool, &e, "v2", "voter").await, unregistered());
}

/// Proposed rule: two concurrent registrations with one token: exactly one succeeds, and the
/// participant holds its credential.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn one_token_registers_once_under_concurrency(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "v1", "voter").await;
    let b = binding(&e, 1, "v1");
    let (k1, k2) = (Key::Secp256k1(10), Key::P256(11));
    let (r1, r2) = tokio::join!(redeem(&app, &t, k1, &b), redeem(&app, &t, k2, &b));
    let won: Vec<_> = [(&r1, k1), (&r2, k2)]
        .into_iter()
        .filter(|(r, _)| r.0 == CREATED)
        .collect();
    assert_eq!(won.len(), 1, "{r1:?} {r2:?}");
    let winner = won[0].1;
    assert_eq!(
        row(&pool, &e, "v1", "voter").await,
        registered(winner, pop(winner, &b), 1, "token")
    );
    assert_eq!(used_tokens(&pool).await, 1);
}

/// Proposed rule: the context call returns the fields of `reg_msg` for the current attempt
/// without consuming the token, and needs no Bearer token.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn the_context_call_does_not_consume_the_token(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "a1", "authority").await;
    let expected = json!({
        "core_instance_id": hex0x(&CORE_INSTANCE_ID),
        "election_id": e,
        "attempt_no": 1,
        "external_id": "a1",
        "role": "authority",
    });
    for _ in 0..2 {
        assert_eq!(context(&app, &t).await, (OK, expected.clone()));
    }
    assert_eq!(used_tokens(&pool).await, 0);
    let key = Key::P256(12);
    assert_eq!(
        redeem(&app, &t, key, &binding(&e, 1, "a1")).await.0,
        CREATED
    );
}

/// Proposed rule: the token travels only in a JSON body, and a token registration names no
/// election or external ID (400 for an unknown field, nothing stored).
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn the_token_travels_only_in_the_body(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "v1", "voter").await;
    let (status, _) = call(
        &app,
        "GET",
        &format!("/v1/registration/context?token={t}"),
        None,
        None,
    )
    .await;
    assert_ne!(status, OK);
    let (status, _) = call(&app, "GET", &format!("/v1/registration/{t}"), None, None).await;
    assert_ne!(status, OK);

    let key = Key::Secp256k1(13);
    let base = json!({
        "token": t,
        "kind": key.kind_name(),
        "credential": hex0x(&key.credential()),
        "pop": hex0x(&pop(key, &binding(&e, 1, "v1"))),
    });
    for (field, value) in [("external_id", json!("v2")), ("election_id", json!(e))] {
        let mut body = base.clone();
        body[field] = value;
        let (status, _) = call(&app, "POST", "/v1/registration", None, Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}");
    }
    assert_eq!(row(&pool, &e, "v1", "voter").await, unregistered());
    assert_eq!(row(&pool, &e, "v2", "voter").await, unregistered());
    assert_eq!(used_tokens(&pool).await, 0);
}

// ---- registration ----

/// [EL-05] A valid PoP of each kind and form registers, through the Main API and with a token:
/// stored with the credential, the PoP, `pop_attempt_no` and the channel.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_valid_pop_of_each_kind_registers(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let keys = [
        Key::P256(20),
        Key::WebAuthn(21),
        Key::Secp256k1(22),
        Key::Eoa(23),
    ];
    for (i, key) in keys.into_iter().enumerate() {
        // One election per key, so v1 and v2 register once each.
        let e = election(&app, &format!("e{i}")).await;
        let (status, body) = register(&app, &e, "v1", "voter", key).await;
        assert_eq!(status, CREATED, "{key:?}: {body}");
        let b1 = binding(&e, 1, "v1");
        assert_eq!(
            row(&pool, &e, "v1", "voter").await,
            registered(key, pop(key, &b1), 1, "interface")
        );

        let t = token(&app, &e, "v2", "voter").await;
        let other = match key {
            Key::P256(s) => Key::P256(s + 10),
            Key::WebAuthn(s) => Key::WebAuthn(s + 10),
            Key::Secp256k1(s) => Key::Secp256k1(s + 10),
            Key::Eoa(s) => Key::Eoa(s + 10),
        };
        let b2 = binding(&e, 1, "v2");
        let (status, body) = redeem(&app, &t, other, &b2).await;
        assert_eq!(status, CREATED, "{other:?}: {body}");
        assert_eq!(
            row(&pool, &e, "v2", "voter").await,
            registered(other, pop(other, &b2), 1, "token")
        );
    }
}

/// [EL-04] [SM-31] While attempt 2 is current, a PoP made for attempt 1 is a 422 on both paths
/// and nothing is stored; a PoP for attempt 2 registers with `pop_attempt_no` 2.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_pop_for_an_earlier_attempt_is_refused(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    second_attempt(&pool, &e).await;
    let key = Key::Secp256k1(30);
    let old = pop(key, &binding(&e, 1, "v1"));
    let (status, body) = register_with(&app, &e, "v1", "voter", key, &old).await;
    assert_eq!(status, UNPROCESSABLE, "{body}");
    let t = token(&app, &e, "v1", "voter").await;
    assert_eq!(redeem_with(&app, &t, key, &old).await.0, UNPROCESSABLE);
    assert_eq!(row(&pool, &e, "v1", "voter").await, unregistered());
    assert_eq!(context(&app, &t).await.1["attempt_no"], 2);

    let current = pop(key, &binding(&e, 2, "v1"));
    assert_eq!(redeem_with(&app, &t, key, &current).await.0, CREATED);
    assert_eq!(
        row(&pool, &e, "v1", "voter").await,
        registered(key, current, 2, "token")
    );
}

/// [EL-05] A PoP over another external ID, another kind or another credential is a 422, and
/// nothing is stored.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_pop_over_other_fields_is_refused(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let b = binding(&e, 1, "v1");
    for key in [
        Key::P256(31),
        Key::WebAuthn(32),
        Key::Secp256k1(33),
        Key::Eoa(34),
    ] {
        let other_id = pop(key, &binding(&e, 1, "v2"));
        let wrong_kind = match key.kind() {
            CredentialKind::Eoa => CredentialKind::Secp256k1,
            _ => CredentialKind::Eoa,
        };
        let other_kind = key.sign(message(&b, wrong_kind, &key.credential()));
        let decoy = match key {
            Key::P256(_) | Key::WebAuthn(_) => Key::P256(35),
            _ => Key::Secp256k1(35),
        };
        let other_credential = key.sign(message(&b, key.kind(), &decoy.credential()));
        for bad in [other_id, other_kind, other_credential] {
            let (status, body) = register_with(&app, &e, "v1", "voter", key, &bad).await;
            assert_eq!(status, UNPROCESSABLE, "{key:?}: {body}");
        }
    }
    assert_eq!(row(&pool, &e, "v1", "voter").await, unregistered());
}

/// [EL-05] An invalid PoP or credential is refused before anything is stored: the row and the
/// token stay untouched, and the token still registers a valid PoP afterwards.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn an_invalid_pop_changes_nothing(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "v1", "voter").await;
    let b = binding(&e, 1, "v1");
    let key = Key::P256(36);
    let mut bad = pop(key, &b);
    bad[10] ^= 1;
    assert_eq!(redeem_with(&app, &t, key, &bad).await.0, UNPROCESSABLE);

    let mut off_curve = key.credential();
    off_curve[63] ^= 1;
    let body = json!({
        "token": t,
        "kind": "p256",
        "credential": hex0x(&off_curve),
        "pop": hex0x(&pop(key, &b)),
    });
    let (status, _) = call(&app, "POST", "/v1/registration", None, Some(&body)).await;
    assert_eq!(status, UNPROCESSABLE);

    assert_eq!(row(&pool, &e, "v1", "voter").await, unregistered());
    assert_eq!(used_tokens(&pool).await, 0);
    assert_eq!(redeem(&app, &t, key, &b).await.0, CREATED);
}

/// [EL-03] [SM-14] An authority's credential through the Main API is a 403 and nothing is
/// stored; with a token it registers, kind 1 or 2.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn authorities_register_only_with_a_token(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    for (id, key) in [("a1", Key::P256(40)), ("a2", Key::Secp256k1(41))] {
        let (status, body) = register(&app, &e, id, "authority", key).await;
        assert_eq!(status, FORBIDDEN, "{body}");
        assert_eq!(row(&pool, &e, id, "authority").await, unregistered());

        let t = token(&app, &e, id, "authority").await;
        let b = binding(&e, 1, id);
        assert_eq!(redeem(&app, &t, key, &b).await.0, CREATED);
        assert_eq!(
            row(&pool, &e, id, "authority").await,
            registered(key, pop(key, &b), 1, "token")
        );
    }
}

/// [EL-02] An authority's EOA (kind 3), even with a valid PoP, is a 422; the token stays unused.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn an_authority_eoa_is_refused(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "a1", "authority").await;
    let (status, body) = redeem(&app, &t, Key::Eoa(42), &binding(&e, 1, "a1")).await;
    assert_eq!(status, UNPROCESSABLE, "{body}");
    assert_eq!(row(&pool, &e, "a1", "authority").await, unregistered());
    assert_eq!(used_tokens(&pool).await, 0);
}

/// [EL-01] A credential value registered in the election is a 409 for any other participant, of
/// either role and through either path, also under another kind with the same address; another
/// election may register it.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_credential_registers_once_per_election(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    assert_eq!(
        register(&app, &e, "v1", "voter", Key::Secp256k1(50))
            .await
            .0,
        CREATED
    );
    assert_eq!(
        register(&app, &e, "v2", "voter", Key::Secp256k1(50))
            .await
            .0,
        CONFLICT
    );
    // The same address as an EOA.
    assert_eq!(
        register(&app, &e, "v2", "voter", Key::Eoa(50)).await.0,
        CONFLICT
    );
    let t = token(&app, &e, "a1", "authority").await;
    let key = Key::Secp256k1(50);
    assert_eq!(
        redeem(&app, &t, key, &binding(&e, 1, "a1")).await.0,
        CONFLICT
    );

    let t = token(&app, &e, "a2", "authority").await;
    assert_eq!(
        redeem(&app, &t, Key::P256(51), &binding(&e, 1, "a2"))
            .await
            .0,
        CREATED
    );
    assert_eq!(
        register(&app, &e, "v3", "voter", Key::WebAuthn(51)).await.0,
        CONFLICT
    );

    for (id, role) in [("v2", "voter"), ("v3", "voter"), ("a1", "authority")] {
        assert_eq!(row(&pool, &e, id, role).await, unregistered(), "{id}");
    }
    assert_eq!(used_tokens(&pool).await, 1);

    let other = election(&app, "other").await;
    assert_eq!(
        register(&app, &other, "v1", "voter", Key::Secp256k1(50))
            .await
            .0,
        CREATED
    );
}

/// D-07 of #36: a participant that already has a credential is a 409 on both paths, and the
/// stored credential and the token are unchanged (replacement is #59).
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn a_second_registration_is_refused(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "v1", "voter").await;
    let first = Key::Secp256k1(60);
    assert_eq!(register(&app, &e, "v1", "voter", first).await.0, CREATED);
    let stored = row(&pool, &e, "v1", "voter").await;
    assert_eq!(
        register(&app, &e, "v1", "voter", Key::Eoa(61)).await.0,
        CONFLICT
    );
    assert_eq!(
        redeem(&app, &t, Key::P256(62), &binding(&e, 1, "v1"))
            .await
            .0,
        CONFLICT
    );
    assert_eq!(row(&pool, &e, "v1", "voter").await, stored);
    assert_eq!(used_tokens(&pool).await, 0);
}

/// Eligibility §2 (state Ready): outside Ready both paths are a 409 and nothing is stored.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn registration_only_in_ready(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    let t = token(&app, &e, "a1", "authority").await;
    set_state(&pool, &e, "starting").await;
    assert_eq!(
        register(&app, &e, "v1", "voter", Key::Eoa(70)).await.0,
        CONFLICT
    );
    let key = Key::Secp256k1(71);
    assert_eq!(
        redeem(&app, &t, key, &binding(&e, 1, "a1")).await.0,
        CONFLICT
    );
    assert_eq!(row(&pool, &e, "v1", "voter").await, unregistered());
    assert_eq!(row(&pool, &e, "a1", "authority").await, unregistered());
    assert_eq!(used_tokens(&pool).await, 0);
}

/// Proposed rule: the progress counts listed and registered voters and authorities, after each
/// registration, refusal and removal.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn progress_counts_listed_and_registered(pool: PgPool) {
    let (app, e) = setup(&pool).await;
    assert_eq!(progress(&app, &e).await, counts((4, 0), (2, 0)));
    register(&app, &e, "v1", "voter", Key::Eoa(80)).await;
    assert_eq!(progress(&app, &e).await, counts((4, 1), (2, 0)));
    register(&app, &e, "v2", "voter", Key::Eoa(80)).await; // 409: the same credential
    assert_eq!(progress(&app, &e).await, counts((4, 1), (2, 0)));
    let t = token(&app, &e, "a1", "authority").await;
    redeem(&app, &t, Key::P256(81), &binding(&e, 1, "a1")).await;
    assert_eq!(progress(&app, &e).await, counts((4, 1), (2, 1)));
    let t = token(&app, &e, "v2", "voter").await;
    redeem(&app, &t, Key::WebAuthn(82), &binding(&e, 1, "v2")).await;
    assert_eq!(progress(&app, &e).await, counts((4, 2), (2, 1)));
    let uri = format!("/v1/elections/{e}/participants/remove");
    let body = json!({"participants": [{"external_id": "v1", "role": "voter"}]});
    send(&app, "POST", &uri, body).await;
    assert_eq!(progress(&app, &e).await, counts((3, 1), (2, 1)));
}

// ---- secrets and external IDs stay out of errors, logs and Debug ----

/// Collects what a `tracing` subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// One global subscriber at TRACE for the whole test binary (as in `tests/auth_conformance.rs`).
fn init_logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    })
}

/// Proposed rule (P1, `src/Design.md` §8): with a sentinel external ID and a sentinel token, no
/// error body, no log line at any level and no `Debug` output of the registration types holds
/// either, nor the token Core-API issued.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #36"]
async fn tokens_and_external_ids_stay_out_of_errors_logs_and_debug(pool: PgPool) {
    const EXT: &str = "SENTINELEXT-7f3a";
    let sentinel_token = hex0x(&[0x5e; 32]);
    let logs = init_logs();
    let app = app_with_operator(pool.clone()).await;
    let e = election(&app, "e").await;
    let uri = format!("/v1/elections/{e}/participants");
    let body = json!({"participants": [
        {"external_id": EXT, "role": "voter"},
        {"external_id": EXT, "role": "authority"},
    ]});
    assert_eq!(send(&app, "POST", &uri, body).await.0, CREATED);
    let issued = token(&app, &e, EXT, "authority").await;
    let issued_digits = issued.trim_start_matches("0x").to_owned();

    let b = binding(&e, 1, EXT);
    let key = Key::Secp256k1(90);
    let mut bad = pop(key, &b);
    bad[0] ^= 1;
    let mut errors = vec![
        register(&app, &e, EXT, "authority", key).await,
        register_with(&app, &e, EXT, "voter", key, &bad).await,
        issue_with(
            &app,
            &e,
            json!({"external_id": EXT, "role": "voter", "ttl_secs": 0}),
        )
        .await,
        context(&app, &sentinel_token).await,
        redeem(&app, &sentinel_token, key, &b).await,
        redeem_with(&app, &issued, key, &bad).await,
        redeem(&app, &issued, Key::Eoa(91), &b).await,
    ];
    assert_eq!(register(&app, &e, EXT, "voter", key).await.0, CREATED);
    errors.push(register(&app, &e, EXT, "voter", Key::Eoa(92)).await);
    errors.push(redeem(&app, &issued, key, &b).await);
    for (status, body) in &errors {
        assert!(!status.is_success(), "{body}");
        let text = body.to_string();
        for secret in [EXT, &sentinel_token[2..], &issued_digits] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    let token: RegistrationToken = serde_json::from_value(json!(sentinel_token)).unwrap();
    let pop_hex = hex0x(&pop(key, &b));
    let debug = [
        format!("{token:?}"),
        format!(
            "{:?}",
            IssuedToken {
                token: token.clone(),
                expires_at: 0
            }
        ),
        format!(
            "{:?}",
            serde_json::from_value::<IssueToken>(json!({"external_id": EXT, "role": "voter"}))
                .unwrap()
        ),
        format!(
            "{:?}",
            serde_json::from_value::<InterfaceRegistration>(json!({
                "external_id": EXT, "role": "voter", "kind": "secp256k1",
                "credential": hex0x(&key.credential()), "pop": pop_hex,
            }))
            .unwrap()
        ),
        format!(
            "{:?}",
            serde_json::from_value::<TokenRequest>(json!({ "token": sentinel_token })).unwrap()
        ),
        format!(
            "{:?}",
            serde_json::from_value::<TokenRegistration>(json!({
                "token": sentinel_token, "kind": "secp256k1",
                "credential": hex0x(&key.credential()), "pop": pop_hex,
            }))
            .unwrap()
        ),
        format!(
            "{:?}",
            TokenContext {
                core_instance_id: hex0x(&CORE_INSTANCE_ID),
                election_id: e.parse().unwrap(),
                attempt_no: 1,
                external_id: EXT.into(),
                role: "voter".into(),
            }
        ),
    ];
    for text in &debug {
        assert!(
            !text.contains(EXT) && !text.contains(&sentinel_token[2..]),
            "{text}"
        );
    }

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("request finished"), "no request was logged");
    for secret in [EXT, &sentinel_token[2..], &issued_digits] {
        assert!(!text.contains(secret), "logged: {secret}");
    }
}
