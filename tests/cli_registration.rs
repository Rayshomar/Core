//! Integration between the native client and Core's token routes.

mod common;

use axum::http::StatusCode;
use protocol::encoding::CredentialKind;
use protocol::merkle::Role;
use serde_json::json;
use signing::{SigningKey, generate_keypair};
use sqlx::PgPool;

/// [EL-02] [EL-04] [EL-05] The authority token survives a role mismatch. A correct
/// registration consumes it and cannot be replayed. Both local curves work over HTTP.
#[sqlx::test(migrations = "db/migrations")]
async fn direct_registration_uses_the_token_context(db: PgPool) {
    let app = common::app_with_operator(db).await;
    let election = common::api_election(&app, "cli").await;
    let path = format!("/v1/elections/{election}");
    let voter = json!({"role": "voter", "external_id": "v"});
    let authority = json!({"role": "authority", "external_id": "a"});
    let participants = json!({"participants": [voter, authority]});
    let uri = format!("{path}/participants");
    let (status, _) = common::send(&app, "POST", &uri, participants).await;
    assert_eq!(status, StatusCode::CREATED);
    let uri = format!("{path}/registration-tokens");
    let (_, v) = common::send(&app, "POST", &uri, voter).await;
    let (_, a) = common::send(&app, "POST", &uri, authority).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::task::spawn_blocking(move || {
        let key = |kind, role| {
            let (_, sealed) = generate_keypair(kind, role, b"test").unwrap();
            SigningKey::unlock(&sealed, b"test").unwrap()
        };
        let voter = key(CredentialKind::P256, Role::Voter);
        let authority = key(CredentialKind::Secp256k1, Role::Authority);
        let token = a["token"].as_str().unwrap();
        assert!(rayshomar_cli::register(&url, &voter, token).is_err());
        rayshomar_cli::register(&url, &authority, token).unwrap();
        assert!(rayshomar_cli::register(&url, &authority, token).is_err());
        rayshomar_cli::register(&url, &voter, v["token"].as_str().unwrap()).unwrap();
    })
    .await
    .unwrap();
    server.abort();
}
