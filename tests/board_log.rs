//! The no-chain board's duplicate DKG messages and the served board log
//! (`GET /v1/attempts/{attempt_id}/board`, data formats §6). Needs `DATABASE_URL` (a role that may
//! `CREATE DATABASE`).

mod common;

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use protocol::board::{BROADCAST, BoardEntry, DkgMessage, Eligibility, PublishedKeys, verify_log};
use protocol::encoding::{BlobRef, CredentialKind, ElectionConfig, Party, session_id};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf};
use rayshomar_core::auth::MainApiAuth;
use rayshomar_core::bulletin::{BoardError, BulletinBoard, DbBoard, Submitter};
use rayshomar_core::config::Config;
use rayshomar_core::http::{AppState, router};
use rayshomar_core::secrets::{DevBackend, OperatorSigner, SecretBackend};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "tttttttttttttttttttttttttttttttt";

async fn signer(key: &str) -> Arc<dyn OperatorSigner> {
    let key = key.to_owned();
    DevBackend::from_lookup(move |name| (name == "KEY").then(|| key.clone()))
        .signer(&"env:KEY".parse().unwrap())
        .await
        .unwrap()
}

/// Core's operator and one kind-2 authority.
struct Keys {
    operator: Arc<dyn OperatorSigner>,
    authority: Arc<dyn OperatorSigner>,
}

impl Keys {
    async fn new() -> Self {
        Self {
            operator: signer(&format!("0x{}", "11".repeat(32))).await,
            authority: signer(&format!("0x{}", "22".repeat(32))).await,
        }
    }

    fn authority_party(&self) -> Party {
        let address = self.authority.address();
        Party {
            leaf: leaf(
                Role::Authority,
                CredentialKind::Secp256k1,
                address.as_slice(),
                1,
            ),
            kind: CredentialKind::Secp256k1.into(),
            credential: address.to_vec().into(),
        }
    }

    /// The authority's signature over `keccak256(payload)` (kind 2, [DF-21]).
    fn by_authority(&self, m: &DkgMessage) -> Submitter {
        let sig = self.authority.sign_hash(keccak256(m.abi_encode())).unwrap();
        Submitter::Party {
            signature: sig.to_vec().into(),
        }
    }
}

fn message(board: &DbBoard, round: u16, leaf: B256, to: u16, bytes: &str) -> DkgMessage {
    DkgMessage {
        sessionId: session_id(board.chain_id(), board.address()),
        round,
        leaf,
        to,
        data: BlobRef {
            strategy: 1,
            hash: keccak256(bytes),
            size: bytes.len() as u64,
            uri: String::new(),
        },
        payload: Bytes::copy_from_slice(bytes.as_bytes()),
    }
}

/// A fresh no-chain attempt's board, initialized with the authority and Core-API.
async fn board(pool: &PgPool, keys: &Keys) -> (DbBoard, AttemptId) {
    let attempt = AttemptId::try_from(common::attempt(pool).await).unwrap();
    let board = DbBoard::new(pool.clone(), keys.operator.clone(), attempt);
    let core = Party {
        leaf: B256::ZERO,
        kind: CredentialKind::Secp256k1.into(),
        credential: keys.operator.address().to_vec().into(),
    };
    let config = ElectionConfig {
        coreOperator: keys.operator.address(),
        ..Default::default()
    };
    board
        .initialize(
            config,
            vec![keys.authority_party(), core],
            2,
            Eligibility::default(),
        )
        .await
        .unwrap();
    (board, attempt)
}

/// [DF-22] [SM-32] A second DKG message with the same `(round, leaf, to)` is refused and nothing
/// appended: a replay of the same signed payload, other bytes, and Core's own; another round or
/// `to` is accepted.
#[sqlx::test(migrations = "db/migrations")]
async fn duplicate_dkg_messages_are_refused(pool: PgPool) {
    let keys = Keys::new().await;
    let (board, _) = board(&pool, &keys).await;
    let leaf = keys.authority_party().leaf;

    let first = message(&board, 0, leaf, BROADCAST, "a");
    let submitter = keys.by_authority(&first);
    board
        .post_dkg_message(first.clone(), submitter.clone())
        .await
        .unwrap();
    let own = message(&board, 0, B256::ZERO, BROADCAST, "a");
    board
        .post_dkg_message(own.clone(), Submitter::Operator)
        .await
        .unwrap();
    let before = board.log(0).await.unwrap();

    let other_bytes = message(&board, 0, leaf, BROADCAST, "b");
    let own_other_bytes = message(&board, 0, B256::ZERO, BROADCAST, "b");
    let cases = [
        ("replay", first, submitter),
        (
            "other bytes",
            other_bytes.clone(),
            keys.by_authority(&other_bytes),
        ),
        ("Core's replay", own, Submitter::Operator),
        ("Core's other bytes", own_other_bytes, Submitter::Operator),
    ];
    for (case, m, submitter) in cases {
        match board.post_dkg_message(m, submitter).await {
            Err(BoardError::Duplicate) => {}
            other => panic!("{case}: {other:?}"),
        }
        assert_eq!(
            board.log(0).await.unwrap(),
            before,
            "{case}: the log changed"
        );
    }

    for m in [
        message(&board, 1, leaf, BROADCAST, "a"),
        message(&board, 0, leaf, 0, "a"),
    ] {
        let submitter = keys.by_authority(&m);
        board.post_dkg_message(m, submitter).await.unwrap();
    }
}

// ---- GET /v1/attempts/{attempt_id}/board ----

fn app(db: PgPool) -> Router {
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
    router(AppState::new(db, Arc::new(config), main_api))
}

async fn get(app: &Router, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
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
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A board with the configuration, Core's and the authority's DKG messages, the keys and the
/// unlock.
async fn full_board(pool: &PgPool, keys: &Keys) -> AttemptId {
    let (board, attempt) = board(pool, keys).await;
    let own = message(&board, 0, B256::ZERO, BROADCAST, "core");
    board
        .post_dkg_message(own, Submitter::Operator)
        .await
        .unwrap();
    let theirs = message(&board, 0, keys.authority_party().leaf, BROADCAST, "theirs");
    let submitter = keys.by_authority(&theirs);
    board.post_dkg_message(theirs, submitter).await.unwrap();
    board.publish_keys(PublishedKeys::default()).await.unwrap();
    board.unlock().await.unwrap();
    attempt
}

fn hex_field(v: &Value) -> String {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    assert!(
        s.starts_with("0x")
            && s[2..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "not 0x lowercase hex ([DF-19]): {s}"
    );
    s.to_owned()
}

/// The served entries, read back as `BoardEntry`.
fn entries(body: &Value) -> Vec<BoardEntry> {
    body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| BoardEntry {
            seq: e["seq"].as_u64().unwrap(),
            prev_hash: hex_field(&e["prev_hash"]).parse().unwrap(),
            kind: e["kind"].as_u64().unwrap().try_into().unwrap(),
            payload: hex_field(&e["payload"]).parse().unwrap(),
            timestamp: e["timestamp"].as_u64().unwrap(),
            entry_hash: hex_field(&e["entry_hash"]).parse().unwrap(),
            signature: hex_field(&e["signature"]).parse().unwrap(),
            submitter_signature: match &e["submitter_signature"] {
                Value::Null => None,
                v => Some(hex_field(v).parse().unwrap()),
            },
        })
        .collect()
}

/// [DF-14] [DF-15] The served log has every entry with both signatures, in `0x` lowercase hex, the
/// board ID, the operator and the head; it passes `verify_log` with the operator, and the
/// response marks a test election.
#[sqlx::test(migrations = "db/migrations")]
async fn served_log_verifies_and_marks_a_test_election(pool: PgPool) {
    let keys = Keys::new().await;
    let attempt = full_board(&pool, &keys).await;
    let app = app(pool.clone());

    let (status, body) = get(&app, &format!("/v1/attempts/{attempt}/board"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["test_election"], true);
    let board_id: Address = hex_field(&body["board_id"]).parse().unwrap();
    assert_eq!(board_id, attempt.board_id());
    let operator: Address = hex_field(&body["operator"]).parse().unwrap();
    assert_eq!(operator, keys.operator.address());

    let log = entries(&body);
    assert_eq!(log.len(), 5);
    assert_eq!(
        log,
        DbBoard::new(pool, keys.operator.clone(), attempt)
            .log(0)
            .await
            .unwrap()
    );
    assert!(log[1].submitter_signature.is_none());
    assert!(log[2].submitter_signature.is_some());
    verify_log(&log, operator).unwrap();
    assert_eq!(body["head"]["seq"], 4);
    let head: B256 = hex_field(&body["head"]["entry_hash"]).parse().unwrap();
    assert_eq!(head, log[4].entry_hash);
}

/// [DF-14] Pages of `limit` entries from `from_seq` join into the whole log, every page with the
/// same head; `limit` outside 1 to 256 is refused.
#[sqlx::test(migrations = "db/migrations")]
async fn served_log_pages(pool: PgPool) {
    let keys = Keys::new().await;
    let attempt = full_board(&pool, &keys).await;
    let app = app(pool);
    let uri = |query: &str| format!("/v1/attempts/{attempt}/board?{query}");

    let (_, whole) = get(&app, &uri(""), Some(TOKEN)).await;
    let mut joined = Vec::new();
    for from in [0, 2, 4] {
        let (status, page) =
            get(&app, &uri(&format!("from_seq={from}&limit=2")), Some(TOKEN)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["head"], whole["head"], "head of page {from}");
        let entries = page["entries"].as_array().unwrap();
        assert_eq!(entries.len(), if from == 4 { 1 } else { 2 });
        joined.extend(entries.iter().cloned());
    }
    assert_eq!(Value::from(joined), whole["entries"]);

    let (status, past) = get(&app, &uri("from_seq=9"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(past["entries"], Value::Array(Vec::new()));
    assert_eq!(past["head"], whole["head"]);

    for bad in ["limit=0", "limit=257", "from_seq=-1", "limit=x"] {
        let (status, body) = get(&app, &uri(bad), Some(TOKEN)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(body["error"], "bad_request", "{bad}");
    }
}

/// [DF-14] The log sits behind the Main API Bearer check (401 without a valid token), and only a
/// no-chain attempt has one: 404 for an unknown attempt or an EVM attempt, 400 for a
/// non-canonical attempt ID ([DF-19]).
#[sqlx::test(migrations = "db/migrations")]
async fn served_log_needs_a_token_and_a_no_chain_attempt(pool: PgPool) {
    let keys = Keys::new().await;
    let attempt = full_board(&pool, &keys).await;
    let app = app(pool.clone());
    let uri = format!("/v1/attempts/{attempt}/board");

    for token in [None, Some("u".repeat(32).as_str())] {
        let (status, body) = get(&app, &uri, token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{token:?}");
        assert!(body.get("entries").is_none());
    }

    let unknown = Uuid::now_v7();
    let (status, _) = get(&app, &format!("/v1/attempts/{unknown}/board"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The same attempt, its election switched to an EVM target.
    let org: Uuid = sqlx::query_scalar(
        "SELECT e.organization_id FROM election e JOIN election_attempt a ON a.election_id = e.id
         WHERE a.id = $1",
    )
    .bind(Uuid::from(attempt))
    .fetch_one(&pool)
    .await
    .unwrap();
    let deployer = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployer (id, organization_id, scope, chain_id, address)
         VALUES ($1, $2, 'organization', 31337, $3)",
    )
    .bind(deployer)
    .bind(org)
    .bind(vec![0x11_u8; 20])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE election SET target = 'evm', chain_id = 31337, deployer_id = $2
         WHERE id = (SELECT election_id FROM election_attempt WHERE id = $1)",
    )
    .bind(Uuid::from(attempt))
    .bind(deployer)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = get(&app, &uri, Some(TOKEN)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let upper = attempt.to_string().to_uppercase();
    let (status, _) = get(&app, &format!("/v1/attempts/{upper}/board"), Some(TOKEN)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
