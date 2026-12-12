//! Harness shared by the schema tests (`tests/db_*.rs`): database error assertions and the
//! minimal rows needed to reach the table under test. Each test uses `sqlx::test` with
//! `migrations = "db/migrations"`, which needs `DATABASE_URL` (a role that may `CREATE DATABASE`).
#![allow(dead_code)] // every test crate uses a different subset

use sqlx::PgPool;
use uuid::Uuid;

/// SQLSTATE `foreign_key_violation`.
pub const FOREIGN_KEY: &str = "23503";
/// SQLSTATE `unique_violation`.
pub const UNIQUE: &str = "23505";
/// SQLSTATE `check_violation`.
pub const CHECK: &str = "23514";

/// Asserts that `result` failed with the database error `code`.
pub fn assert_sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>, code: &str) {
    let err = result.expect_err("statement must fail");
    let db = err
        .as_database_error()
        .unwrap_or_else(|| panic!("not a database error: {err}"));
    assert_eq!(db.code().as_deref(), Some(code), "{db}");
}

/// Election columns the tests vary; everything else is valid and fixed.
pub struct ElectionOpts {
    pub threshold: i16,
    pub attestations_required: i16,
    pub min_counted: i32,
    pub max_ballots_per_leaf: i16,
    pub target: &'static str,
    pub chain_id: Option<i64>,
    pub deployer_id: Option<Uuid>,
}

impl Default for ElectionOpts {
    fn default() -> Self {
        Self {
            threshold: 2,
            attestations_required: 2,
            min_counted: 1,
            max_ballots_per_leaf: 1,
            target: "none",
            chain_id: None,
            deployer_id: None,
        }
    }
}

/// Inserts an organization and returns its ID.
pub async fn organization(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO organization (id, external_id) VALUES ($1, $2)")
        .bind(id)
        .bind(format!("org-{id}"))
        .execute(pool)
        .await
        .unwrap();
    id
}

/// Inserts an election of `org` with `opts` (the other NOT NULL columns are valid).
pub async fn try_election(
    pool: &PgPool,
    org: Uuid,
    opts: &ElectionOpts,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO election (
             id, organization_id, external_id, name, ballot_type, ballot_params,
             start_at, end_at, threshold, revote_policy, storage_strategy, verifier_set,
             attestations_required, min_counted, max_ballots_per_leaf, dkg_round_secs,
             verification_window_secs, attestation_window_secs, decryption_window_secs,
             result_window_secs, report_invalid, mapping_retention_days,
             target, chain_id, deployer_id)
         VALUES (
             $1, $2, $3, 'Test election', 'single_choice/v1',
             '{\"candidates\": 2, \"allow_blank\": false, \"weighting\": \"none\"}',
             now() + interval '1 day', now() + interval '2 days', $4, 'single', 'calldata', '[]',
             $5, $6, $7, 3600, 3600, 3600, 3600, 3600, false, 0,
             $8::text::deployment_target, $9, $10)",
    )
    .bind(id)
    .bind(org)
    .bind(format!("election-{id}"))
    .bind(opts.threshold)
    .bind(opts.attestations_required)
    .bind(opts.min_counted)
    .bind(opts.max_ballots_per_leaf)
    .bind(opts.target)
    .bind(opts.chain_id)
    .bind(opts.deployer_id)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Inserts a valid no-chain election of `org` and returns its ID.
pub async fn election(pool: &PgPool, org: Uuid) -> Uuid {
    try_election(pool, org, &ElectionOpts::default())
        .await
        .unwrap()
}

/// Inserts a valid no-chain election with attempt 1 in `ready` and returns the attempt's ID.
pub async fn attempt(pool: &PgPool) -> Uuid {
    let org = organization(pool).await;
    let election = election(pool, org).await;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO election_attempt (id, election_id, attempt_no, state)
         VALUES ($1, $2, 1, 'ready')",
    )
    .bind(id)
    .bind(election)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Inserts a participant of `election`; `credential` gives the kind and bytes of its credential,
/// if any. Returns the database result so tests can assert on rejections.
pub async fn try_participant(
    pool: &PgPool,
    election: Uuid,
    external_id: &str,
    role: &str,
    credential: Option<(&str, &[u8])>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO participant (id, election_id, external_id, role, credential_kind, credential)
         VALUES ($1, $2, $3, $4::text::participant_role, $5::text::credential_kind, $6)",
    )
    .bind(id)
    .bind(election)
    .bind(external_id)
    .bind(role)
    .bind(credential.map(|(kind, _)| kind))
    .bind(credential.map(|(_, bytes)| bytes))
    .execute(pool)
    .await?;
    Ok(id)
}

// ---- the Main API router, for the HTTP tests ----

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rayshomar_core::auth::MainApiAuth;
use rayshomar_core::config::Config;
use rayshomar_core::http::{AppState, router};
use serde_json::Value;
use tower::ServiceExt;

/// The Main API token of [`app`].
pub const TOKEN: &str = "tttttttttttttttttttttttttttttttt";

/// The router over `db` with one Main API token, [`TOKEN`].
pub fn app(db: PgPool) -> Router {
    router(state(db))
}

/// The operator key of [`app_with_operator`]: secp256k1 private key 1.
pub const OPERATOR_KEY: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
/// The address of [`OPERATOR_KEY`], lowercase.
pub const OPERATOR: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
/// The address of [`OPERATOR_KEY`], EIP-55.
pub const OPERATOR_EIP55: &str = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
/// The `CORE_INSTANCE_ID` of [`app`], as bytes.
pub const CORE_INSTANCE_ID: [u8; 32] = [1; 32];

/// [`app`] with the dev backend's secrets, [`OPERATOR_KEY`] as `OPERATOR_KEY_REF`.
pub async fn app_with_operator(db: PgPool) -> Router {
    router(state_with_operator(db).await)
}

/// The application state used by [`app_with_operator`].
pub async fn state_with_operator(db: PgPool) -> AppState {
    let state = state_with_operator_key(db, OPERATOR_KEY).await;
    let signer = state
        .secrets
        .as_ref()
        .unwrap()
        .operator_signer
        .as_ref()
        .unwrap();
    assert_eq!(format!("{:#x}", signer.address()), OPERATOR);
    assert_eq!(signer.address().to_checksum(None), OPERATOR_EIP55);
    state
}

/// The application state with an explicit fixture operator key.
pub async fn state_with_operator_key(db: PgPool, key: &'static str) -> AppState {
    use rayshomar_core::secrets::{BackendKind, DevBackend, SecretConfig, Secrets};
    let backend = Arc::new(DevBackend::from_lookup(move |name| {
        (name == "OPERATOR_KEY").then(|| key.to_owned())
    }));
    let config = SecretConfig {
        backend: BackendKind::Dev,
        operator_key_ref: Some("env:OPERATOR_KEY".parse().unwrap()),
        kek_ref: None,
    };
    let secrets = Secrets::load(backend, config).await.unwrap();
    state(db).with_secrets(secrets)
}

fn state(db: PgPool) -> AppState {
    let config = Config::from_lookup(|name| match name {
        "DATABASE_URL" => Some("postgresql://u:p@127.0.0.1:1/db".to_owned()),
        "CORE_INSTANCE_ID" => Some(format!("0x{}", "01".repeat(32))),
        "BACKUP_RETENTION_DAYS" => Some("7".to_owned()),
        _ => None,
    })
    .unwrap();
    let main_api = MainApiAuth::from_lookup(|name| {
        (name == "MAIN_API_TOKENS").then(|| format!("test:{TOKEN}"))
    })
    .unwrap();
    AppState::new(db, Arc::new(config), main_api)
}

/// Sends a request with the Bearer `token` (if any) and a JSON `body` (if any); returns the
/// status and the JSON response.
pub async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// [`call`] with the valid token and a JSON body.
pub async fn send(app: &Router, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    call(app, method, uri, Some(TOKEN), Some(&body)).await
}

/// [`call`] with the valid token and no body.
pub async fn fetch(app: &Router, uri: &str) -> (StatusCode, Value) {
    call(app, "GET", uri, Some(TOKEN), None).await
}

/// A verifier address in the lowercase form.
pub const VERIFIER: &str = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
/// A second verifier address, so *q* = 2 passes the guards.
pub const VERIFIER_2: &str = "0x00000000000000000000000000000000000000b2";

/// A valid create body of `POST /v1/elections`: only the fields without a default.
pub fn minimal(org: &str, external_id: &str) -> Value {
    serde_json::json!({
        "organization_id": org,
        "external_id": external_id,
        "name": "Board election",
        "ballot_type": "single_choice/v1",
        "ballot_params": {"candidates": 3, "allow_blank": true, "weighting": "none"},
        "start_at": 1_900_000_000,
        "end_at": 1_900_086_400,
        "threshold": 2,
        "revote_policy": "single",
        "storage_strategy": "calldata",
        "verifier_set": [VERIFIER, VERIFIER_2],
        "attestations_required": 2,
        "target": "none",
    })
}

/// Creates an organization and an election through the API; returns the election's ID.
pub async fn api_election(app: &Router, external_id: &str) -> String {
    let (_, org) = send(
        app,
        "POST",
        "/v1/organizations",
        serde_json::json!({"external_id": external_id}),
    )
    .await;
    let org = org["organization_id"].as_str().unwrap().to_owned();
    let (status, created) = send(app, "POST", "/v1/elections", minimal(&org, external_id)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["election_id"].as_str().unwrap().to_owned()
}
