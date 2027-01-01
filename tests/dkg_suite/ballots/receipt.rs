//! A matching commitment and a matching signed receipt are separate checks.

use rayshomar_cli::{HttpBoard, check_saved};

use super::*;

/// [BS-20] [CO-22] The operator signs the entry, so check the saved hash and leaf
/// against that exact record even after the board head advances.
#[sqlx::test(migrations = "db/migrations")]
async fn check_saved_receipt_after_verification(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let c = &e.ceremony;
    let attempt = c.attempt;
    let operator = c.cast.f.operator.address();
    let ct = e.ciphertext(VOTER);
    let signed = e.submission(VOTER, &ct);
    let r = c.board.submit_ballot(signed).await.unwrap();
    let verdict = rules::batch(&[(0, BallotStatus::Verified, 0)]);
    c.board.post_verification(verdict).await.unwrap();
    let mut saved = json!({
        "test_election": true, "attempt": attempt,
        "leaf": e.voter(VOTER), "payload_hash": keccak256(&ct)
    });
    let app = e.app().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::task::spawn_blocking(move || {
        let board = HttpBoard::new(&url, common::TOKEN, attempt, operator).unwrap();
        let check = |data: &Value| check_saved(&board, data.to_string().as_bytes());
        assert_eq!(check(&saved).unwrap()["status"], "verified");
        saved["seq"] = json!(r.seq);
        saved["entry_hash"] = json!(r.entry_hash);
        saved["head_hash"] = json!(r.head_hash);
        saved["signature"] = json!(r.signature);
        assert_eq!(check(&saved).unwrap()["receipt_matches"], true);
        saved["payload_hash"] = json!(B256::ZERO);
        assert_eq!(check(&saved).unwrap()["receipt_matches"], false);
        saved["signature"] = json!("0x00");
        assert!(check(&saved).is_err());
    })
    .await
    .unwrap();
    server.abort();
}
