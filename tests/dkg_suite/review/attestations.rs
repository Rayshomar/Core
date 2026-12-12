use super::super::*;
use ::dkg::insecure_dev::InsecureDev;
use axum::http::StatusCode;
use rayshomar_core::http::router;
use serde_json::json;

/// [TD-02] A development build requires explicit opt-in to accept q = 1 or to
/// start an election that was previously saved with that configuration.
#[sqlx::test(migrations = "db/migrations")]
async fn one_attestation_requires_the_selected_backend(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let (_, opted_in, _) = c.process(Arc::new(InsecureDev));
    let state = common::state_with_operator(db.clone()).await;
    let disabled = router(state.clone());
    let enabled = router(state.with_lifecycle(opted_in.clone()));
    let (status, org) = common::send(
        &disabled,
        "POST",
        "/v1/organizations",
        json!({"external_id": "dkg-guard"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut body = common::minimal(org["organization_id"].as_str().unwrap(), "single-verifier");
    body["attestations_required"] = json!(1);
    let (status, error) = common::send(&disabled, "POST", "/v1/elections", body.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("attestations_required")
    );
    assert_eq!(c.board.phase().await.unwrap(), Phase::Uninitialized);
    let (status, created) = common::send(&enabled, "POST", "/v1/elections", body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let election = election_of(&db, c.attempt.into()).await;
    let uri = format!("/v1/elections/{election}");
    let edit = json!({"attestations_required": 1});
    let (status, _) = common::send(&disabled, "PATCH", &uri, edit.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, updated) = common::send(&enabled, "PATCH", &uri, edit).await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    let (status, error) = common::send(&disabled, "POST", &format!("{uri}/start"), json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "dkg_backend_required");
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Ready,
        Phase::Uninitialized,
        None,
    )
    .await;
    assert!(c.board.log(0).await.unwrap().is_empty());

    opted_in
        .run(c.attempt, Edge::Start, Actor::Core)
        .await
        .unwrap();
    assert_eq!(c.configuration().await.config.verifierPolicy.q, 1);
    assert_eq!(c.configuration().await.config.backendId, InsecureDev::ID);
}
