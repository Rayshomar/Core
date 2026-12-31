//! Native client through the HTTP router and signed PostgreSQL board.

use protocol::sealed_secret::{Kind, SealedSecret};
use rayshomar_cli::{HttpBoard, check_ballot, inspect, vote};

use super::*;

/// [BS-02] [BS-20] [CO-21] [CO-22] [DF-05] [DF-14] [DF-20] [EL-10]
/// Follow the signed log, encrypt and submit, then independently check the saved commitment.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #43"]
async fn native_vote_and_inclusion(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let attempt = e.ceremony.attempt;
    let operator = e.ceremony.cast.f.operator.address();
    let app = e.app().await;
    let uri = format!("/v1/attempts/{attempt}/ballot-inputs");
    let (status, _) = common::call(&app, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let voter = e.voter(VOTER);
    let receipt = tokio::task::spawn_blocking(move || {
        let client = |pin| HttpBoard::new(&url, common::TOKEN, attempt, pin).unwrap();
        assert!(inspect(&client(Address::repeat_byte(1))).is_err());
        let board = client(operator);
        assert_eq!(inspect(&board).unwrap()["phase"], "open");
        let mut secret = vec![2, 1]; // secp256k1, voter
        secret.extend_from_slice(&rules::VOTER_KEYS[VOTER].0.parse::<B256>().unwrap().0);
        let kdf = Default::default();
        let sealed = SealedSecret::seal(Kind::SigningKey, kdf, b"test", &secret).unwrap();
        let key = signing::SigningKey::unlock(&sealed, b"test").unwrap();
        let path = std::env::temp_dir().join(format!("{attempt}.json"));
        let receipt = vote(&board, &key, &[1], &path).unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["payload_hash"], receipt["payload_hash"]);
        assert_eq!(saved["leaf"], json!(voter));
        assert_eq!(saved["attempt"], json!(attempt));
        let hash = serde_json::from_value(saved["payload_hash"].clone()).unwrap();
        let found = check_ballot(&board, voter, hash).unwrap();
        assert_eq!(found["inclusion"], "included");
        assert_eq!(found["status"], "pending");
        assert_eq!(found["entry_hash"], receipt["entry_hash"]);
        let other = check_ballot(&board, voter, B256::ZERO).unwrap();
        assert_eq!(other["inclusion"], "mismatch");
        let missing = check_ballot(&board, B256::ZERO, hash).unwrap();
        assert_eq!(missing["inclusion"], "missing");
        std::fs::remove_file(path).unwrap();
        receipt
    })
    .await
    .unwrap();
    server.abort();
    let log = e.ceremony.log().await;
    let entry = log.last().unwrap();
    let ballot = Ballot::abi_decode_validate(&entry.payload).unwrap();
    assert_eq!(receipt["payload_hash"], json!(ballot.payloadHash));
    assert_eq!(receipt["entry_hash"], json!(entry.entry_hash));
    assert_eq!(receipt["signature"], json!(entry.signature));
    assert_eq!(receipt["seq"], entry.seq);
    assert!(ballot.has_valid_signature(entry.submitter_signature.as_ref().unwrap()));
}
