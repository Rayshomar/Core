//! Conformance tests, pending #36: the configuration guards of `rayshomar_core::elections::guards`
//! on *t* ([SM-01]), *q* ([TD-02], [SM-19]), the verifier set ([TD-03], [SM-16]) and the
//! durations (the validation side of [SM-38]), with the Proposed rules of that module's rustdoc.
//! The HTTP tests need `DATABASE_URL` (a role that may `CREATE DATABASE`).

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::{OPERATOR, OPERATOR_EIP55, VERIFIER, app, app_with_operator, fetch, send};
use rayshomar_core::elections::Config;
use rayshomar_core::elections::guards::{
    GuardContext, NO_CHAIN_LOWER_BOUND_SECS, Violation, check,
};
use serde_json::{Value, json};
use sqlx::PgPool;

/// A second verifier, distinct from [`VERIFIER`].
const VERIFIER_2: &str = "0x00000000000000000000000000000000000000b2";
/// [`VERIFIER`] in EIP-55.
const VERIFIER_EIP55: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const ZERO: &str = "0x0000000000000000000000000000000000000000";

/// The five durations of BA-16, by field name.
const DURATIONS: [&str; 5] = [
    "dkg_round_secs",
    "verification_window_secs",
    "attestation_window_secs",
    "decryption_window_secs",
    "result_window_secs",
];

const BOUND: u32 = 100;

/// A configuration every guard accepts under [`ctx`].
fn config() -> Config {
    Config {
        name: "Board election".into(),
        ballot_type: "single_choice/v1".into(),
        ballot_params: json!({"candidates": 3, "allow_blank": true, "weighting": "none"}),
        start_at: 1_900_000_000,
        end_at: 1_900_086_400,
        threshold: 2,
        revote_policy: "single".into(),
        storage_strategy: "calldata".into(),
        verifier_set: vec![VERIFIER.into(), VERIFIER_2.into()],
        attestations_required: 2,
        min_counted: 1,
        max_ballots_per_leaf: 10,
        dkg_round_secs: 600,
        verification_window_secs: 3600,
        attestation_window_secs: 3600,
        decryption_window_secs: 3600,
        result_window_secs: 3600,
        registration_mode: "interface_or_token".into(),
        report_invalid: false,
        mapping_retention_days: 0,
        target: "none".into(),
    }
}

fn ctx() -> GuardContext {
    GuardContext {
        operator: OPERATOR.parse().unwrap(),
        allow_single_attestation: false,
        lower_bound_secs: BOUND,
    }
}

fn set_duration(c: &mut Config, field: &str, secs: i32) {
    match field {
        "dkg_round_secs" => c.dkg_round_secs = secs,
        "verification_window_secs" => c.verification_window_secs = secs,
        "attestation_window_secs" => c.attestation_window_secs = secs,
        "decryption_window_secs" => c.decryption_window_secs = secs,
        "result_window_secs" => c.result_window_secs = secs,
        _ => unreachable!("{field}"),
    }
}

fn verifiers(c: &mut Config, list: &[&str]) {
    c.verifier_set = list.iter().map(|s| (*s).to_owned()).collect();
}

/// Asserts that `c` breaks exactly the rules `expected`, in any order.
fn assert_violations(c: &Config, ctx: &GuardContext, expected: &[Violation]) {
    let mut got = check(c, ctx).expect_err("the configuration must be refused");
    let mut expected = expected.to_vec();
    got.sort_by_key(|v| format!("{v:?}"));
    expected.sort_by_key(|v| format!("{v:?}"));
    assert_eq!(got, expected);
}

// ---- check(), at function level ----

/// The base configuration passes every guard.
#[test]
fn a_valid_configuration_passes() {
    assert_eq!(check(&config(), &ctx()), Ok(()));
}

/// [SM-01] *t* 0 and 1 are refused, 2 is accepted.
#[test]
fn threshold_is_at_least_two() {
    for t in [0, 1] {
        let mut c = config();
        c.threshold = t;
        assert_violations(&c, &ctx(), &[Violation::Threshold]);
    }
    let mut c = config();
    c.threshold = 2;
    assert_eq!(check(&c, &ctx()), Ok(()));
}

/// [TD-02] [SM-19] *q* = 0 is refused, also where *q* = 1 is allowed.
#[test]
fn zero_attestations_are_refused() {
    for allow in [false, true] {
        let mut c = config();
        c.attestations_required = 0;
        let ctx = GuardContext {
            allow_single_attestation: allow,
            ..ctx()
        };
        assert_violations(&c, &ctx, &[Violation::AttestationsRequired]);
    }
}

/// [TD-02] [SM-19] *q* = 1 is accepted only with `allow_single_attestation` (the `insecure-dev`
/// backend, ADR-0066).
#[test]
fn one_attestation_only_with_insecure_dev() {
    let mut c = config();
    c.attestations_required = 1;
    assert_violations(&c, &ctx(), &[Violation::AttestationsRequired]);
    let allowed = GuardContext {
        allow_single_attestation: true,
        ..ctx()
    };
    assert_eq!(check(&c, &allowed), Ok(()));
}

/// Proposed rule: the verifier set holds at least *q* distinct, non-zero addresses.
#[test]
fn the_verifier_set_holds_q_distinct_addresses() {
    let mut c = config();
    verifiers(&mut c, &[VERIFIER]);
    assert_violations(&c, &ctx(), &[Violation::TooFewVerifiers]);

    let mut c = config();
    c.attestations_required = 3;
    assert_violations(&c, &ctx(), &[Violation::TooFewVerifiers]);

    let mut c = config();
    verifiers(&mut c, &[]);
    assert_violations(&c, &ctx(), &[Violation::TooFewVerifiers]);
}

/// Proposed rule: a duplicate, also in another letter case, is refused by index, and does not
/// count towards *q*.
#[test]
fn duplicate_verifiers_are_refused() {
    let mut c = config();
    verifiers(&mut c, &[VERIFIER, VERIFIER_2, VERIFIER]);
    assert_violations(&c, &ctx(), &[Violation::DuplicateVerifier(2)]);

    let mut c = config();
    verifiers(&mut c, &[VERIFIER, VERIFIER_EIP55, VERIFIER_2]);
    assert_violations(&c, &ctx(), &[Violation::DuplicateVerifier(1)]);

    let mut c = config();
    verifiers(&mut c, &[VERIFIER, VERIFIER]);
    assert_violations(
        &c,
        &ctx(),
        &[Violation::DuplicateVerifier(1), Violation::TooFewVerifiers],
    );
}

/// Proposed rule: the zero address is refused by index and does not count towards *q*.
#[test]
fn the_zero_address_is_refused() {
    let mut c = config();
    verifiers(&mut c, &[VERIFIER, VERIFIER_2, ZERO]);
    assert_violations(&c, &ctx(), &[Violation::ZeroVerifier(2)]);

    let mut c = config();
    verifiers(&mut c, &[ZERO, VERIFIER]);
    assert_violations(
        &c,
        &ctx(),
        &[Violation::ZeroVerifier(0), Violation::TooFewVerifiers],
    );
}

/// [TD-03] [SM-16] Core-API's operator address is never a verifier, lowercase or EIP-55.
#[test]
fn the_operator_is_never_a_verifier() {
    for operator in [OPERATOR, OPERATOR_EIP55] {
        let mut c = config();
        verifiers(&mut c, &[VERIFIER, VERIFIER_2, operator]);
        assert_violations(&c, &ctx(), &[Violation::OperatorIsVerifier(2)]);
        let mut c = config();
        verifiers(&mut c, &[operator, VERIFIER, VERIFIER_2]);
        assert_violations(&c, &ctx(), &[Violation::OperatorIsVerifier(0)]);
    }
}

/// [SM-38] Each duration must exceed the lower bound: at the bound refused, bound + 1 accepted.
#[test]
fn each_duration_exceeds_the_lower_bound() {
    for field in DURATIONS {
        for secs in [0, 1, BOUND as i32] {
            let mut c = config();
            set_duration(&mut c, field, secs);
            assert_violations(&c, &ctx(), &[Violation::Duration(field)]);
        }
        let mut c = config();
        set_duration(&mut c, field, BOUND as i32 + 1);
        assert_eq!(check(&c, &ctx()), Ok(()), "{field}");
    }
}

/// [SM-01] [TD-02] [TD-03] [SM-38] Every violation is listed, not only the first.
#[test]
fn every_violation_is_listed() {
    let mut c = config();
    c.threshold = 1;
    c.attestations_required = 0;
    verifiers(&mut c, &[VERIFIER, VERIFIER_2, OPERATOR]);
    for field in DURATIONS {
        set_duration(&mut c, field, BOUND as i32);
    }
    let mut expected = vec![
        Violation::Threshold,
        Violation::AttestationsRequired,
        Violation::OperatorIsVerifier(2),
    ];
    expected.extend(DURATIONS.map(Violation::Duration));
    assert_violations(&c, &ctx(), &expected);
}

// ---- the guards in POST and PATCH /v1/elections ----

/// A create body that passes every guard of a no-chain election.
fn valid(org: &str, external_id: &str) -> Value {
    let mut body = common::minimal(org, external_id);
    body["verifier_set"] = json!([VERIFIER, VERIFIER_2]);
    body
}

async fn organization(app: &Router) -> String {
    let (status, org) = send(
        app,
        "POST",
        "/v1/organizations",
        json!({"external_id": "o"}),
    )
    .await;
    assert!(status.is_success(), "{org}");
    org["organization_id"].as_str().unwrap().to_owned()
}

async fn create(app: &Router, body: Value) -> (StatusCode, Value) {
    send(app, "POST", "/v1/elections", body).await
}

/// Asserts a 422 `validation_failed` whose message names `field` and holds none of `hidden`.
fn assert_refused((status, body): (StatusCode, Value), field: &str, hidden: &[&str]) {
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {body}");
    assert_eq!(body["error"], "validation_failed", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains(field), "{field}: {message}");
    for value in hidden {
        assert!(
            !message.to_lowercase().contains(&value.to_lowercase()),
            "{message}"
        );
    }
}

/// The violating changes of an election, each with the field its 422 names. Every one is valid
/// as far as `#138`'s checks go.
fn violations() -> Vec<(&'static str, Value)> {
    let mut cases = vec![
        ("threshold", json!({"threshold": 1})),
        ("attestations_required", json!({"attestations_required": 0})),
        ("verifier_set", json!({"verifier_set": [VERIFIER]})),
        ("verifier_set", json!({"attestations_required": 3})),
        (
            "verifier_set[1]",
            json!({"verifier_set": [VERIFIER, VERIFIER_EIP55, VERIFIER_2]}),
        ),
        (
            "verifier_set[2]",
            json!({"verifier_set": [VERIFIER, VERIFIER_2, ZERO]}),
        ),
        (
            "verifier_set[2]",
            json!({"verifier_set": [VERIFIER, VERIFIER_2, OPERATOR]}),
        ),
        (
            "verifier_set[2]",
            json!({"verifier_set": [VERIFIER, VERIFIER_2, OPERATOR_EIP55]}),
        ),
    ];
    for field in DURATIONS {
        cases.push((field, json!({ field: NO_CHAIN_LOWER_BOUND_SECS })));
    }
    cases
}

/// [SM-01] On create: *t* 0 and 1 are a 422 naming `threshold`, 2 is accepted.
#[sqlx::test(migrations = "db/migrations")]
async fn create_refuses_a_threshold_below_two(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    for t in [0, 1] {
        let mut body = valid(&org, &format!("e{t}"));
        body["threshold"] = json!(t);
        assert_refused(create(&app, body).await, "threshold", &[]);
    }
    let mut body = valid(&org, "e2");
    body["threshold"] = json!(2);
    assert_eq!(create(&app, body).await.0, StatusCode::CREATED);
}

/// [TD-02] [SM-19] On create: *q* = 0 is a 422 naming `attestations_required`.
#[sqlx::test(migrations = "db/migrations")]
async fn create_refuses_zero_attestations(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    let mut body = valid(&org, "e");
    body["attestations_required"] = json!(0);
    assert_refused(create(&app, body).await, "attestations_required", &[]);
}

/// [TD-02] [SM-19] Without the `insecure-dev` backend, *q* = 1 is a 422 naming
/// `attestations_required`, on create and on edit.
#[cfg(not(feature = "insecure-dev"))]
#[sqlx::test(migrations = "db/migrations")]
async fn one_attestation_is_refused_in_the_default_build(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    let mut body = valid(&org, "e");
    body["attestations_required"] = json!(1);
    assert_refused(create(&app, body).await, "attestations_required", &[]);

    let (status, created) = create(&app, valid(&org, "e2")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let before = fetch(&app, &uri).await.1;
    let res = send(&app, "PATCH", &uri, json!({"attestations_required": 1})).await;
    assert_refused(res, "attestations_required", &[]);
    assert_eq!(fetch(&app, &uri).await.1, before);
}

/// [TD-02] With the `insecure-dev` backend, *q* = 1 is accepted.
#[cfg(feature = "insecure-dev")]
#[sqlx::test(migrations = "db/migrations")]
async fn one_attestation_is_accepted_with_insecure_dev(pool: PgPool) {
    use std::sync::Arc;

    use protocol::ids::AttemptId;
    use rayshomar_core::elections::transitions::{DkgHook, Lifecycle};
    use rayshomar_core::http::router;
    use rayshomar_core::secrets::BoxFuture;
    use rayshomar_core::workers::scheduler::system_clock;

    #[derive(Debug)]
    struct SelectedDevelopmentBackend;

    impl DkgHook for SelectedDevelopmentBackend {
        fn backend_id(&self) -> Option<&str> {
            Some(dkg::INSECURE_DEV_BACKEND_ID)
        }

        fn started(&self, _: AttemptId) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    let state = common::state_with_operator(pool.clone()).await;
    let signer = state
        .secrets
        .as_ref()
        .unwrap()
        .operator_signer
        .clone()
        .unwrap();
    let app = router(state.with_lifecycle(Lifecycle::no_chain_with_dkg(
        pool,
        signer,
        common::CORE_INSTANCE_ID.into(),
        system_clock(),
        Arc::new(SelectedDevelopmentBackend),
    )));
    let org = organization(&app).await;
    let mut body = valid(&org, "e");
    body["attestations_required"] = json!(1);
    body["verifier_set"] = json!([VERIFIER]);
    assert_eq!(create(&app, body).await.0, StatusCode::CREATED);
}

/// [TD-03] [SM-16] On create: too few verifiers, a duplicate, the zero address and the operator
/// (lowercase and EIP-55) are each a 422 naming the field or entry, never echoing the address.
#[sqlx::test(migrations = "db/migrations")]
async fn create_refuses_a_bad_verifier_set(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    for (i, (field, change)) in violations().into_iter().enumerate() {
        if !field.starts_with("verifier_set") {
            continue;
        }
        let mut body = valid(&org, &format!("e{i}"));
        for (k, v) in change.as_object().unwrap() {
            body[k] = v.clone();
        }
        assert_refused(create(&app, body).await, field, &[OPERATOR]);
    }
}

/// [SM-38] On create: each duration at [`NO_CHAIN_LOWER_BOUND_SECS`] is a 422 naming it; one
/// second more is accepted.
#[sqlx::test(migrations = "db/migrations")]
async fn create_refuses_a_duration_at_the_bound(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    for field in DURATIONS {
        let mut body = valid(&org, &format!("{field}-at"));
        body[field] = json!(NO_CHAIN_LOWER_BOUND_SECS);
        assert_refused(create(&app, body).await, field, &[]);
        let mut body = valid(&org, &format!("{field}-above"));
        body[field] = json!(NO_CHAIN_LOWER_BOUND_SECS + 1);
        let (status, created) = create(&app, body).await;
        assert_eq!(status, StatusCode::CREATED, "{field}: {created}");
    }
}

/// [SM-01] [TD-02] [SM-19] [TD-03] [SM-16] [SM-38] An edit is checked on the merged
/// configuration: each change that introduces a violation is a 422 naming it, and the stored
/// election is unchanged.
#[sqlx::test(migrations = "db/migrations")]
async fn an_edit_that_introduces_a_violation_changes_nothing(pool: PgPool) {
    let app = app_with_operator(pool).await;
    let org = organization(&app).await;
    let (status, created) = create(&app, valid(&org, "e")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let (_, before) = fetch(&app, &uri).await;
    for (field, change) in violations() {
        let res = send(&app, "PATCH", &uri, change.clone()).await;
        assert_refused(res, field, &[OPERATOR]);
        assert_eq!(fetch(&app, &uri).await.1, before, "{change}");
    }
    // A valid edit still goes through.
    let (status, _) = send(&app, "PATCH", &uri, json!({"threshold": 3})).await;
    assert_eq!(status, StatusCode::OK);
}

/// [TD-03] Without an operator key the verifier set cannot be checked: create and edit are a 503,
/// and nothing is stored or changed.
#[sqlx::test(migrations = "db/migrations")]
async fn without_an_operator_key_elections_are_refused(pool: PgPool) {
    let with = app_with_operator(pool.clone()).await;
    let without = app(pool.clone());
    let org = organization(&with).await;
    let (status, created) = create(&with, valid(&org, "e")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let uri = format!("/v1/elections/{}", created["election_id"].as_str().unwrap());
    let (_, before) = fetch(&with, &uri).await;

    let (status, body) = create(&without, valid(&org, "e2")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "service_unavailable");
    let (status, body) = send(&without, "PATCH", &uri, json!({"threshold": 3})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(fetch(&with, &uri).await.1, before);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM election")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}
