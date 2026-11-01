//! `POST /v1/organizations`, `POST /v1/elections`, `GET` and `PATCH /v1/elections/{id}`
//! (`src/Design.md` §4, data formats §5). Needs `DATABASE_URL` (a role that may `CREATE DATABASE`).

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::{VERIFIER, VERIFIER_2, app_with_operator, call, fetch, minimal, send};
use rayshomar_core::elections::guards::MAX_VERIFIERS;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const OK: StatusCode = StatusCode::OK;
const CREATED: StatusCode = StatusCode::CREATED;
const UNPROCESSABLE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const CONFLICT: StatusCode = StatusCode::CONFLICT;

async fn organization(app: &Router, external_id: &str) -> String {
    let (status, body) = send(
        app,
        "POST",
        "/v1/organizations",
        json!({"external_id": external_id}),
    )
    .await;
    assert_eq!(status, OK, "{body}");
    body["organization_id"].as_str().unwrap().to_owned()
}

async fn create(app: &Router, body: Value) -> (StatusCode, Value) {
    send(app, "POST", "/v1/elections", body).await
}

/// Asserts a 422 `validation_failed` whose message mentions every field of `fields` and none of
/// `echoed`.
fn assert_invalid(res: (StatusCode, Value), fields: &[&str], echoed: &[&str]) {
    let (status, body) = res;
    assert_eq!(status, UNPROCESSABLE, "{body}");
    assert_eq!(body["error"], "validation_failed", "{body}");
    let message = body["message"].as_str().unwrap();
    for f in fields {
        assert!(message.contains(f), "{f} missing in {message}");
    }
    for v in echoed {
        assert!(!message.contains(v), "{v} echoed in {message}");
    }
}

/// Every endpoint of the Main API sub-router refuses a missing and a wrong token.
#[sqlx::test(migrations = "db/migrations")]
async fn every_endpoint_needs_the_bearer_token(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let id = Uuid::now_v7();
    let endpoints = [
        ("POST", "/v1/organizations".to_owned()),
        ("POST", "/v1/elections".to_owned()),
        ("GET", format!("/v1/elections/{id}")),
        ("PATCH", format!("/v1/elections/{id}")),
        ("POST", format!("/v1/elections/{id}/participants")),
        ("GET", format!("/v1/elections/{id}/participants")),
        ("POST", format!("/v1/elections/{id}/participants/remove")),
    ];
    for (method, uri) in endpoints {
        for token in [None, Some("wrong-token-wrong-token-wrong-token")] {
            let (status, _) = call(&app, method, &uri, token, Some(&json!({}))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }
}

/// An organization is created by its external ID, and the same ID gives the same
/// `organization_id`.
#[sqlx::test(migrations = "db/migrations")]
async fn organization_create_is_idempotent(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let first = organization(&app, "org/1?a%b").await;
    assert_eq!(organization(&app, "org/1?a%b").await, first);
    assert_ne!(organization(&app, "org-2").await, first);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM organization")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
}

/// [DF-18] An external ID of 0 or 129 bytes, with a space or a non-ASCII byte is a 422, for
/// organizations and elections; 1 and 128 printable bytes are accepted; no value is echoed.
#[sqlx::test(migrations = "db/migrations")]
async fn external_ids_follow_df_18(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    let bad = [
        String::new(),
        "a".repeat(129),
        "has space".to_owned(),
        "é".to_owned(),
        "tab\t".to_owned(),
    ];
    for id in &bad {
        assert_invalid(
            send(
                &app,
                "POST",
                "/v1/organizations",
                json!({"external_id": id}),
            )
            .await,
            &["external_id"],
            &["has space"],
        );
        assert_invalid(
            create(&app, minimal(&org, id)).await,
            &["external_id"],
            &["has space"],
        );
    }
    assert_invalid(
        send(&app, "POST", "/v1/organizations", json!({})).await,
        &["external_id: required"],
        &[],
    );
    for ok in ["x".to_owned(), "~".repeat(128)] {
        organization(&app, &ok).await;
        assert_eq!(create(&app, minimal(&org, &ok)).await.0, CREATED);
    }
}

/// Create writes the election, its attempt 1 in `ready` and `current_attempt_id` in one go; the
/// read returns every field, including the defaults of the fields left out.
#[sqlx::test(migrations = "db/migrations")]
async fn create_then_read_round_trips_every_field(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let org = organization(&app, "org").await;
    let (status, created) = create(&app, minimal(&org, "e/1")).await;
    assert_eq!(status, CREATED, "{created}");
    let (election_id, attempt_id) = (
        created["election_id"].as_str().unwrap(),
        created["attempt_id"].as_str().unwrap(),
    );

    let (status, e) = fetch(&app, &format!("/v1/elections/{election_id}")).await;
    assert_eq!(status, OK);
    let mut expected = minimal(&org, "e/1");
    let fields = expected.as_object_mut().unwrap();
    fields.insert("election_id".into(), election_id.into());
    fields.insert("attempt_id".into(), attempt_id.into());
    fields.insert("attempt_no".into(), 1.into());
    fields.insert("state".into(), "ready".into());
    // The provisional defaults.
    for (k, v) in [
        ("min_counted", json!(1)),
        ("max_ballots_per_leaf", json!(10)),
        ("dkg_round_secs", json!(600)),
        ("verification_window_secs", json!(3600)),
        ("attestation_window_secs", json!(3600)),
        ("decryption_window_secs", json!(3600)),
        ("result_window_secs", json!(3600)),
        ("registration_mode", json!("interface_or_token")),
        ("report_invalid", json!(false)),
        ("mapping_retention_days", json!(0)),
    ] {
        fields.insert(k.into(), v);
    }
    assert_eq!(e, expected);

    let row: (Uuid, i32, String) = sqlx::query_as(
        "SELECT a.id, a.attempt_no, a.state::text FROM election e
         JOIN election_attempt a ON a.id = e.current_attempt_id WHERE e.id = $1",
    )
    .bind(election_id.parse::<Uuid>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (row.0.to_string().as_str(), row.1, row.2.as_str()),
        (attempt_id, 1, "ready")
    );

    // Every field given explicitly comes back as given (the address in lowercase).
    let mut full = minimal(&org, "e/2");
    let f = full.as_object_mut().unwrap();
    for (k, v) in [
        ("min_counted", json!(5)),
        ("max_ballots_per_leaf", json!(3)),
        ("dkg_round_secs", json!(700)),
        ("verification_window_secs", json!(701)),
        ("attestation_window_secs", json!(702)),
        ("decryption_window_secs", json!(703)),
        ("result_window_secs", json!(704)),
        ("report_invalid", json!(true)),
        ("mapping_retention_days", json!(30)),
        (
            "verifier_set",
            json!(["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", VERIFIER_2]),
        ),
    ] {
        f.insert(k.into(), v);
    }
    let (_, created) = create(&app, full.clone()).await;
    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let (_, e) = fetch(&app, &uri).await;
    full["verifier_set"] = json!([VERIFIER, VERIFIER_2]);
    for (k, v) in full.as_object().unwrap() {
        assert_eq!(&e[k], v, "{k}");
    }
}

/// Ids are UUID v7 (hyphenated lowercase) and the same external ID in two organizations is fine.
#[sqlx::test(migrations = "db/migrations")]
async fn ids_are_uuid_v7_and_external_ids_are_per_organization(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let (a, b) = (organization(&app, "a").await, organization(&app, "b").await);
    for org in [&a, &b] {
        let (status, created) = create(&app, minimal(org, "same")).await;
        assert_eq!(status, CREATED);
        for key in ["election_id", "attempt_id"] {
            let id: Uuid = created[key].as_str().unwrap().parse().unwrap();
            assert_eq!(id.get_version_num(), 7);
        }
    }
    assert_eq!(a.parse::<Uuid>().unwrap().get_version_num(), 7);
}

/// A second election with the same `(organization, external_id)` is a 409; an unknown
/// organization is a 404; a refused create leaves nothing behind.
#[sqlx::test(migrations = "db/migrations")]
async fn duplicates_and_unknown_organizations(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let org = organization(&app, "org").await;
    assert_eq!(create(&app, minimal(&org, "e")).await.0, CREATED);
    let (status, body) = create(&app, minimal(&org, "e")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (CONFLICT, Some("conflict"))
    );
    let (status, _) = create(&app, minimal(&Uuid::now_v7().to_string(), "e")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM election_attempt")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

/// [DF-19] An uppercase-hex or bad-checksum verifier address, and a braced or uppercase UUID, are
/// a 422 that names the field and echoes no value.
#[sqlx::test(migrations = "db/migrations")]
async fn byte_strings_and_uuids_follow_df_19(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    let upper = "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
    let bad_checksum = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let no_prefix = "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    let short = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae";
    for bad in [upper, bad_checksum, no_prefix, short] {
        let mut body = minimal(&org, "e");
        body["verifier_set"] = json!([VERIFIER, bad]);
        assert_invalid(create(&app, body).await, &["verifier_set[1]"], &[bad]);
    }
    let mut body = minimal(&org, "e");
    body["verifier_set"] = json!(["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", VERIFIER_2]);
    assert_eq!(
        create(&app, body).await.0,
        CREATED,
        "a valid EIP-55 address is accepted"
    );

    let plain = Uuid::now_v7();
    for bad in [
        format!("{{{plain}}}"),
        plain.to_string().to_uppercase(),
        plain.simple().to_string(),
        "0192f4a8-7b3c-4d2e-8f1a-3b4c5d6e7f80".to_owned(), // version 4
    ] {
        assert_invalid(
            create(&app, minimal(&bad, "x")).await,
            &["organization_id"],
            &[bad.as_str()],
        );
    }
}

/// Every problem is listed in one 422, by field name.
#[sqlx::test(migrations = "db/migrations")]
async fn every_problem_is_listed(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    let mut body = minimal(&org, "bad id");
    body["start_at"] = json!(1_900_086_400);
    body["end_at"] = json!(1_900_000_000);
    body["threshold"] = json!(1);
    body["attestations_required"] = json!(0);
    body["min_counted"] = json!(0);
    body["max_ballots_per_leaf"] = json!(40_000);
    body["dkg_round_secs"] = json!(0);
    body["mapping_retention_days"] = json!(-1);
    body["revote_policy"] = json!("nope");
    body["name"] = json!("");
    body["ballot_params"] = json!({"candidates": 0, "allow_blank": true, "weighting": "none"});
    assert_invalid(
        create(&app, body).await,
        &[
            "external_id",
            "start_at",
            "threshold",
            "attestations_required",
            "min_counted",
            "max_ballots_per_leaf",
            "dkg_round_secs",
            "mapping_retention_days",
            "revote_policy",
            "name",
            "ballot_params",
        ],
        &["bad id"],
    );
    let mut body = minimal(&org, "e");
    body["end_at"] = body["start_at"].clone();
    assert_invalid(create(&app, body).await, &["start_at"], &[]);
    let mut body = minimal(&org, "e");
    body["end_at"] = json!(i64::MAX);
    assert_invalid(create(&app, body).await, &["end_at"], &[]);
    let mut body = minimal(&org, "e");
    for field in [
        "name",
        "ballot_params",
        "verifier_set",
        "target",
        "threshold",
    ] {
        body.as_object_mut().unwrap().remove(field);
    }
    assert_invalid(
        create(&app, body).await,
        &[
            "name: required",
            "ballot_params: required",
            "verifier_set: required",
            "target: required",
            "threshold: required",
        ],
        &[],
    );
    // A value of the wrong JSON type is a malformed body.
    let mut body = minimal(&org, "e");
    body["threshold"] = json!("two");
    assert_eq!(create(&app, body).await.0, StatusCode::BAD_REQUEST);
}

/// `ballot_params` is read through `protocol::ballot`: a weighting other than `none`, a missing or
/// unknown key and too many candidates are refused.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_params_go_through_the_ballot_type(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    for params in [
        json!({"candidates": 3, "allow_blank": true, "weighting": "scale"}),
        json!({"candidates": 3, "allow_blank": true}),
        json!({"candidates": 3, "allow_blank": true, "weighting": "none", "extra": 1}),
        json!({"candidates": 70_000, "allow_blank": true, "weighting": "none"}),
        json!("three"),
    ] {
        let mut body = minimal(&org, "e");
        body["ballot_params"] = params;
        assert_invalid(create(&app, body).await, &["ballot_params"], &[]);
    }
}

/// D-07 of #36: each unsupported value is a 422 whose code names the issue that lifts it.
#[sqlx::test(migrations = "db/migrations")]
async fn staging_refusals_name_their_issue(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    let cases = [
        (
            "ballot_type",
            json!("multi_choice/v1"),
            "ballot_type_pending_58",
        ),
        (
            "revote_policy",
            json!("last_counts"),
            "revote_policy_pending_61",
        ),
        (
            "registration_mode",
            json!("token_only"),
            "registration_mode_pending_59",
        ),
        (
            "storage_strategy",
            json!("offchain"),
            "storage_strategy_pending_56",
        ),
        ("target", json!("evm"), "target_pending_52"),
    ];
    for (field, value, code) in cases {
        let mut body = minimal(&org, "e");
        body[field] = value;
        let (status, body) = create(&app, body).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (UNPROCESSABLE, Some(code)),
            "{field}: {body}"
        );
        assert!(body["message"].as_str().unwrap().contains(field));
    }
    let mut body = minimal(&org, "e");
    body["target"] = json!("evm");
    body["storage_strategy"] = json!("offchain");
    let (_, body) = create(&app, body).await;
    let message = body["message"].as_str().unwrap();
    assert!(
        message.contains("target") && message.contains("storage_strategy"),
        "{message}"
    );
    // The values that are supported stay accepted.
    for (i, (field, value)) in [
        ("storage_strategy", "storage"),
        ("registration_mode", "interface_or_token"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body = minimal(&org, &format!("ok{i}"));
        body[field] = json!(value);
        assert_eq!(create(&app, body).await.0, CREATED, "{field}");
    }
}

/// An unknown election is a 404 and a malformed ID a 400, on read and edit.
#[sqlx::test(migrations = "db/migrations")]
async fn unknown_and_malformed_election_ids(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let unknown = format!("/v1/elections/{}", Uuid::now_v7());
    assert_eq!(fetch(&app, &unknown).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&app, "PATCH", &unknown, json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    for bad in ["not-a-uuid", &Uuid::now_v7().to_string().to_uppercase()] {
        assert_eq!(
            fetch(&app, &format!("/v1/elections/{bad}")).await.0,
            StatusCode::BAD_REQUEST
        );
    }
}

/// Edit changes any configuration field of an election whose attempt is `ready`; what it leaves
/// out is kept; organization and external ID are immutable.
#[sqlx::test(migrations = "db/migrations")]
async fn edit_in_ready_round_trips_every_field(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app, "org").await;
    let (_, created) = create(&app, minimal(&org, "e")).await;
    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let (_, before) = fetch(&app, &uri).await;

    let change = json!({
        "name": "Renamed",
        "ballot_params": {"candidates": 5, "allow_blank": false, "weighting": "none"},
        "start_at": 1_900_000_100,
        "end_at": 1_900_000_200,
        "threshold": 3,
        "storage_strategy": "storage",
        "verifier_set": [
            "0x0000000000000000000000000000000000000001",
            "0x0000000000000000000000000000000000000002",
            "0x0000000000000000000000000000000000000003"
        ],
        "attestations_required": 3,
        "min_counted": 7,
        "max_ballots_per_leaf": 2,
        "dkg_round_secs": 11,
        "verification_window_secs": 12,
        "attestation_window_secs": 13,
        "decryption_window_secs": 14,
        "result_window_secs": 15,
        "report_invalid": true,
        "mapping_retention_days": 9,
    });
    let (status, edited) = send(&app, "PATCH", &uri, change.clone()).await;
    assert_eq!(status, OK, "{edited}");
    let (_, after) = fetch(&app, &uri).await;
    assert_eq!(after, edited, "the response is the stored election");
    for (k, v) in change.as_object().unwrap() {
        assert_eq!(&after[k], v, "{k}");
    }
    for k in [
        "election_id",
        "organization_id",
        "external_id",
        "attempt_id",
        "attempt_no",
        "state",
        "ballot_type",
        "revote_policy",
        "registration_mode",
        "target",
    ] {
        assert_eq!(after[k], before[k], "{k}");
    }

    // A single field leaves the others alone.
    let (_, one) = send(&app, "PATCH", &uri, json!({"name": "Again"})).await;
    assert_eq!(one["name"], "Again");
    assert_eq!(one["threshold"], 3);

    for field in ["organization_id", "external_id"] {
        let (status, body) = send(&app, "PATCH", &uri, json!({ field: "other" })).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (UNPROCESSABLE, Some("validation_failed")),
            "{field}"
        );
    }
    // An invalid edit changes nothing: a threshold below 2, a staging refusal, a start after the
    // stored end, an unknown field.
    for (bad, expected) in [
        (json!({"threshold": 1}), UNPROCESSABLE),
        (json!({"target": "evm"}), UNPROCESSABLE),
        (json!({"start_at": 1_999_999_999}), UNPROCESSABLE),
        (json!({"unknown": 1}), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            send(&app, "PATCH", &uri, bad.clone()).await.0,
            expected,
            "{bad}"
        );
    }
    assert_eq!(fetch(&app, &uri).await.1, one);
}

/// `n` distinct, non-zero verifier addresses.
fn verifiers(n: usize) -> Value {
    (1..=n).map(|i| format!("0x{i:040x}")).collect()
}

/// The verifier set holds at most `MAX_VERIFIERS` entries (**Proposed**, [TD-03]): one more is a
/// 422 naming `verifier_set` on a create (nothing stored) and on an edit (the row unchanged).
#[sqlx::test(migrations = "db/migrations")]
async fn the_verifier_set_is_capped(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let org = organization(&app, "org").await;
    let mut body = minimal(&org, "e");
    body["verifier_set"] = verifiers(MAX_VERIFIERS + 1);
    assert_invalid(create(&app, body.clone()).await, &["verifier_set"], &[]);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM election")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);

    body["verifier_set"] = verifiers(MAX_VERIFIERS);
    let (status, created) = create(&app, body).await;
    assert_eq!(status, CREATED, "{created}");

    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let (_, before) = fetch(&app, &uri).await;
    let too_many = json!({"verifier_set": verifiers(MAX_VERIFIERS + 1)});
    assert_invalid(
        send(&app, "PATCH", &uri, too_many).await,
        &["verifier_set"],
        &[],
    );
    assert_eq!(fetch(&app, &uri).await.1, before);
    let (status, edited) = send(
        &app,
        "PATCH",
        &uri,
        json!({"verifier_set": [VERIFIER, VERIFIER_2]}),
    )
    .await;
    assert_eq!(status, OK, "{edited}");
    let (status, edited) = send(
        &app,
        "PATCH",
        &uri,
        json!({"verifier_set": verifiers(MAX_VERIFIERS)}),
    )
    .await;
    assert_eq!(
        (status, &edited["verifier_set"]),
        (OK, &verifiers(MAX_VERIFIERS))
    );
}

/// Edit is refused with 409 unless the current attempt is `ready`; the election is unchanged.
#[sqlx::test(migrations = "db/migrations")]
async fn edit_only_while_the_attempt_is_ready(pool: PgPool) {
    let app = app_with_operator(pool.clone()).await;
    let org = organization(&app, "org").await;
    let (_, created) = create(&app, minimal(&org, "e")).await;
    let id = created["election_id"].as_str().unwrap();
    let uri = format!("/v1/elections/{id}");
    for state in [
        "starting",
        "in_progress",
        "stopped",
        "finishing",
        "finished",
        "cancelled",
        "failed",
    ] {
        sqlx::query(
            "UPDATE election_attempt SET state = $1::text::attempt_state WHERE election_id = $2",
        )
        .bind(state)
        .bind(id.parse::<Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let (status, body) = send(&app, "PATCH", &uri, json!({"name": "Late"})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (CONFLICT, Some("conflict")),
            "{state}"
        );
        let (_, e) = fetch(&app, &uri).await;
        assert_eq!(
            (e["name"].as_str(), e["state"].as_str()),
            (Some("Board election"), Some(state))
        );
    }
}

/// The OpenAPI document lists every endpoint with the `bearer` scheme and states the provisional
/// defaults.
#[sqlx::test(migrations = "db/migrations")]
async fn swagger_lists_every_endpoint_with_bearer_and_the_defaults(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let (status, doc) = call(&app, "GET", "/api-docs/openapi.json", None, None).await;
    assert_eq!(status, OK);
    for (path, method) in [
        ("/v1/organizations", "post"),
        ("/v1/elections", "post"),
        ("/v1/elections/{election_id}", "get"),
        ("/v1/elections/{election_id}", "patch"),
        ("/v1/elections/{election_id}/participants", "post"),
        ("/v1/elections/{election_id}/participants", "get"),
        ("/v1/elections/{election_id}/participants/remove", "post"),
    ] {
        let op = &doc["paths"][path][method];
        assert_eq!(op["security"], json!([{"bearer": []}]), "{method} {path}");
        assert!(
            ["Elections", "Participants"].contains(&op["tags"][0].as_str().unwrap()),
            "{method} {path}"
        );
    }
    let body = &doc["components"]["schemas"]["ElectionBody"]["properties"];
    for field in [
        "min_counted",
        "max_ballots_per_leaf",
        "dkg_round_secs",
        "registration_mode",
    ] {
        let description = body[field]["description"].as_str().unwrap();
        assert!(description.contains("rovisional"), "{field}: {description}");
    }
}
