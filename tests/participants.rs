//! `POST` and `GET /v1/elections/{id}/participants`, `POST .../participants/remove`
//! (`src/Design.md` §4, eligibility §1, data formats §5). Needs `DATABASE_URL` (a role that may
//! `CREATE DATABASE`).

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::{api_election, app_with_operator, fetch, send};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const OK: StatusCode = StatusCode::OK;
const CREATED: StatusCode = StatusCode::CREATED;
const UNPROCESSABLE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const CONFLICT: StatusCode = StatusCode::CONFLICT;

fn voter(id: &str) -> Value {
    json!({"external_id": id, "role": "voter"})
}

fn authority(id: &str) -> Value {
    json!({"external_id": id, "role": "authority"})
}

async fn add(app: &Router, election: &str, participants: Vec<Value>) -> (StatusCode, Value) {
    let uri = format!("/v1/elections/{election}/participants");
    send(app, "POST", &uri, json!({ "participants": participants })).await
}

async fn remove(app: &Router, election: &str, participants: Vec<Value>) -> (StatusCode, Value) {
    let uri = format!("/v1/elections/{election}/participants/remove");
    send(app, "POST", &uri, json!({ "participants": participants })).await
}

async fn list(app: &Router, election: &str, query: &str) -> (StatusCode, Value) {
    fetch(
        app,
        &format!("/v1/elections/{election}/participants{query}"),
    )
    .await
}

async fn set_state(pool: &PgPool, election: &str, state: &str) {
    sqlx::query(
        "UPDATE election_attempt SET state = $1::text::attempt_state WHERE election_id = $2",
    )
    .bind(state)
    .bind(election.parse::<Uuid>().unwrap())
    .execute(pool)
    .await
    .unwrap();
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM participant")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Add then list round-trips external ID, role, weight and credential state; the same external ID
/// may be a voter and an authority; IDs with `/`, `?` and `%` work because they travel in bodies.
#[sqlx::test(migrations = "db/migrations")]
async fn add_then_list_round_trips(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let e = api_election(&app, "e").await;
    let (status, body) = add(
        &app,
        &e,
        vec![
            voter("v/1?a%b"),
            json!({"external_id": "v2", "role": "voter", "weight": 1}),
            authority("a1"),
            voter("both"),
            authority("both"),
        ],
    )
    .await;
    assert_eq!((status, &body), (CREATED, &json!({"added": 5})));

    let (status, page) = list(&app, &e, "").await;
    assert_eq!(status, OK);
    assert_eq!(page["next"], Value::Null);
    let rows: Vec<(&str, &str, i64)> = page["participants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["external_id"].as_str().unwrap(),
                p["role"].as_str().unwrap(),
                p["weight"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("v/1?a%b", "voter", 1),
            ("v2", "voter", 1),
            ("a1", "authority", 0),
            ("both", "voter", 1),
            ("both", "authority", 0),
        ]
    );
    for p in page["participants"].as_array().unwrap() {
        let mut keys: Vec<_> = p.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        // Credential kind and registration time are null until registered; there is no PoP.
        assert_eq!(
            keys,
            [
                "credential_kind",
                "external_id",
                "participant_id",
                "registered_at",
                "role",
                "weight"
            ]
        );
        assert_eq!(
            (&p["credential_kind"], &p["registered_at"]),
            (&Value::Null, &Value::Null)
        );
    }
}

/// The list shows the kind and time of a registered credential, and never its PoP.
#[sqlx::test(migrations = "db/migrations")]
async fn list_shows_the_credential_kind_but_never_the_pop(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    add(&app, &e, vec![voter("v1")]).await;
    sqlx::query(
        "UPDATE participant SET credential_kind = 'eoa', credential = decode(repeat('ab', 20), 'hex'),
                pop = decode('beef', 'hex'), registered_via = 'interface', registered_at = to_timestamp(1900000000)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = list(&app, &e, "").await;
    let p = &page["participants"][0];
    assert_eq!(
        (&p["credential_kind"], &p["registered_at"]),
        (&json!("eoa"), &json!(1_900_000_000))
    );
    assert!(!page.to_string().contains("pop") && !page.to_string().contains("beef"));
}

/// Keyset pagination: pages of `limit`, `next` as the next `after`, none on the last page; the
/// role filter; a bad `limit`, `after` or `role` is a 400.
#[sqlx::test(migrations = "db/migrations")]
async fn list_paginates_by_keyset(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let e = api_election(&app, "e").await;
    let batch: Vec<Value> = (0..7).map(|i| voter(&format!("v{i}"))).collect();
    add(&app, &e, batch).await;
    add(&app, &e, vec![authority("a0"), authority("a1")]).await;

    let mut seen = Vec::new();
    let mut after = String::new();
    let mut pages = 0;
    loop {
        let (status, page) = list(&app, &e, &format!("?limit=4{after}")).await;
        assert_eq!(status, OK);
        pages += 1;
        seen.extend(
            page["participants"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["external_id"].as_str().unwrap().to_owned()),
        );
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "a0", "a1"]);

    let (_, page) = list(&app, &e, "?role=authority").await;
    assert_eq!(page["participants"].as_array().unwrap().len(), 2);
    let (_, page) = list(&app, &e, "?role=voter&limit=7").await;
    assert_eq!(
        (
            page["participants"].as_array().unwrap().len(),
            &page["next"]
        ),
        (7, &Value::Null)
    );

    for bad in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?role=king",
        "?after=nope",
        "?after=",
    ] {
        assert_eq!(
            list(&app, &e, bad).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let unknown = Uuid::now_v7();
    assert_eq!(
        fetch(&app, &format!("/v1/elections/{unknown}/participants"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

/// [DF-18] An external ID of 0 or 129 bytes, with a space or a non-ASCII byte is a 422 on add and
/// on remove, and nothing is added.
#[sqlx::test(migrations = "db/migrations")]
async fn external_ids_follow_df_18(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    for bad in [
        String::new(),
        "a".repeat(129),
        "has space".to_owned(),
        "é".to_owned(),
    ] {
        for (status, body) in [
            add(&app, &e, vec![voter("fine"), voter(&bad)]).await,
            remove(&app, &e, vec![voter(&bad)]).await,
        ] {
            assert_eq!(status, UNPROCESSABLE, "{body}");
            let message = body["message"].as_str().unwrap();
            assert!(message.contains("external_id"), "{message}");
            assert!(bad.is_empty() || !message.contains(&bad), "{message}");
        }
    }
    assert_eq!(count(&pool).await, 0);
    assert_eq!(
        add(&app, &e, vec![voter("x"), voter(&"~".repeat(128))])
            .await
            .0,
        CREATED
    );
}

/// Role, weight and batch size rules, every problem listed.
#[sqlx::test(migrations = "db/migrations")]
async fn roles_weights_and_batch_size(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    let (status, body) = add(
        &app,
        &e,
        vec![
            json!({"external_id": "a", "role": "king"}),
            json!({"external_id": "b", "role": "voter", "weight": 2}),
            json!({"external_id": "c", "role": "voter", "weight": 0}),
            json!({"external_id": "d", "role": "authority", "weight": 1}),
        ],
    )
    .await;
    assert_eq!(status, UNPROCESSABLE);
    let message = body["message"].as_str().unwrap();
    for field in ["[0].role", "[1].weight", "[2].weight", "[3].weight"] {
        assert!(message.contains(field), "{field} missing in {message}");
    }
    // Explicit weights equal to the fixed ones are fine.
    let ok = vec![
        json!({"external_id": "v", "role": "voter", "weight": 1}),
        json!({"external_id": "a", "role": "authority", "weight": 0}),
    ];
    assert_eq!(add(&app, &e, ok).await.0, CREATED);

    assert_eq!(add(&app, &e, vec![]).await.0, UNPROCESSABLE);
    let too_many: Vec<Value> = (0..1001).map(|i| voter(&format!("m{i}"))).collect();
    assert_eq!(add(&app, &e, too_many).await.0, UNPROCESSABLE);
    assert_eq!(remove(&app, &e, vec![]).await.0, UNPROCESSABLE);
    let full: Vec<Value> = (0..1000).map(|i| voter(&format!("m{i}"))).collect();
    assert_eq!(add(&app, &e, full).await, (CREATED, json!({"added": 1000})));
    assert_eq!(count(&pool).await, 1002);
}

/// A `(external_id, role)` twice in the request or already in the election is a 409 and the whole
/// batch is refused; the message names no ID.
#[sqlx::test(migrations = "db/migrations")]
async fn duplicates_are_a_conflict_and_all_or_nothing(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    add(&app, &e, vec![voter("v1")]).await;
    for batch in [
        vec![voter("fresh"), voter("fresh")],
        vec![voter("fresh"), voter("v1")],
    ] {
        let (status, body) = add(&app, &e, batch).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (CONFLICT, Some("conflict"))
        );
        assert!(!body.to_string().contains("fresh") && !body.to_string().contains("v1"));
    }
    assert_eq!(count(&pool).await, 1);
    // Another election has its own participants.
    let other = api_election(&app, "e2").await;
    assert_eq!(add(&app, &other, vec![voter("v1")]).await.0, CREATED);
}

/// Remove deletes the participants and their registration tokens, all or none.
#[sqlx::test(migrations = "db/migrations")]
async fn remove_deletes_participants_and_tokens(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    add(&app, &e, vec![voter("v1"), voter("v2"), authority("v1")]).await;
    sqlx::query(
        "INSERT INTO registration_token (id, participant_id, token_hash, expires_at)
         SELECT gen_random_uuid(), id, sha256(external_id::bytea || role::text::bytea),
                now() + interval '1 day'
         FROM participant",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = remove(&app, &e, vec![voter("v1"), authority("v1")]).await;
    assert_eq!((status, body), (OK, json!({"removed": 2})));
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM registration_token")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((count(&pool).await, tokens), (1, 1));

    // Not in the election: 404, and nothing is removed, not even the others of the batch.
    let (status, body) = remove(&app, &e, vec![voter("v2"), voter("ghost")]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    assert!(!body.to_string().contains("ghost"));
    assert_eq!(
        remove(&app, &e, vec![voter("v2"), voter("v2")]).await.0,
        CONFLICT
    );
    assert_eq!(count(&pool).await, 1);
    // The role is part of the key.
    assert_eq!(
        remove(&app, &e, vec![authority("v2")]).await.0,
        StatusCode::NOT_FOUND
    );
}

/// Add and remove are refused with 409 unless the current attempt is `ready`; list still works.
#[sqlx::test(migrations = "db/migrations")]
async fn add_and_remove_only_while_the_attempt_is_ready(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let e = api_election(&app, "e").await;
    add(&app, &e, vec![voter("v1")]).await;
    for state in [
        "starting",
        "in_progress",
        "stopped",
        "finishing",
        "finished",
        "cancelled",
        "failed",
    ] {
        set_state(&pool, &e, state).await;
        for (status, body) in [
            add(&app, &e, vec![voter("late")]).await,
            remove(&app, &e, vec![voter("v1")]).await,
        ] {
            assert_eq!(
                (status, body["error"].as_str()),
                (CONFLICT, Some("conflict")),
                "{state}"
            );
        }
        assert_eq!(list(&app, &e, "").await.0, OK);
        assert_eq!(count(&pool).await, 1, "{state}");
    }
    set_state(&pool, &e, "ready").await;
    assert_eq!(add(&app, &e, vec![voter("late")]).await.0, CREATED);
}

/// An unknown or malformed election on add and remove.
#[sqlx::test(migrations = "db/migrations")]
async fn unknown_and_malformed_election_ids(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let unknown = Uuid::now_v7().to_string();
    assert_eq!(
        add(&app, &unknown, vec![voter("v")]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        remove(&app, &unknown, vec![voter("v")]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        add(&app, "nope", vec![voter("v")]).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, _) = send(
        &app,
        "POST",
        &format!("/v1/elections/{unknown}/participants"),
        json!({"participants": [{"external_id": "v", "role": "voter", "extra": 1}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
