//! Real signed development ceremony, two ballots and a public audit over HTTP.
use super::*;
use axum::{extract::Query, routing::post};
use dkg::insecure_dev::InsecureDev;
use protocol::sealed_secret::{Kind, SealedSecret};
use rayshomar_cli::{
    HttpBoard,
    agent::Agent,
    verifier::{Action, verify},
    vote,
};
use rayshomar_core::{elections::transitions::DkgHook, workers::finishing::Finishing};

fn key(kind: u8, role: u8, bytes: &[u8]) -> signing::SigningKey {
    let mut plain = vec![kind, role];
    plain.extend_from_slice(bytes);
    let sealed = SealedSecret::seal(Kind::SigningKey, Default::default(), b"test", &plain).unwrap();
    signing::SigningKey::unlock(&sealed, b"test").unwrap()
}

/// [SM-17] [SM-18] [KG-15] [KG-16] [KG-17] [BT-11] [BT-12] [SM-10]
/// [BT-15] [BT-16] [TD-15] [DF-13] [DF-25] [DF-26] [DF-27]
/// Use the CLI's ordinary inputs. The auditor has no authority snapshot or DB connection.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #45"]
async fn verify_attest_and_audit_through_http(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let attempt = c.attempt;
    let election = election_of(&db, attempt.into()).await;
    common::try_participant(
        &db,
        election,
        "v2",
        "voter",
        Some(("secp256k1", c.cast.voters[1].address().as_slice())),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE election SET min_counted=2, start_at=now()-interval '1 hour', end_at=now()-interval '1 minute' WHERE id=$1")
        .bind(election).execute(&db).await.unwrap();
    let (start, end) = times(&db, attempt).await;
    c.now.store(start, Ordering::SeqCst);
    let (coordinator, lifecycle, tick) = c.process(Arc::new(InsecureDev));
    tick.tick().await.unwrap();
    let params = c.params().await;
    let (_, approval) = c.approval(&params, &InsecureDev, Who::K1);
    c.post(&params, Who::K1, &approval).await;
    let store = c.artifacts.clone();
    let app = rayshomar_core::http::router(
        common::state_with_operator_key(db.clone(), fixtures::ANVIL_KEY_0)
            .await
            .with_lifecycle(lifecycle.clone()),
    )
    .route(
        "/api/v0/cat",
        post(move |Query(q): Query<HashMap<String, String>>| async move {
            store.chunks.lock().unwrap()[&format!("ipfs://{}", q["arg"])][0].to_vec()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let operator = c.cast.f.operator.address();
    let path = std::env::temp_dir().join(format!("{attempt}.agent"));
    let authority = c.cast.f.p256.to_bytes().to_vec();
    let step = async |stage: u8| {
        let url = url.clone();
        let path = path.clone();
        let authority = authority.clone();
        tokio::task::spawn_blocking(move || {
            let board = HttpBoard::new(&url, common::TOKEN, attempt, operator).unwrap();
            let account = |hex: &str| key(2, 1, hex.parse::<B256>().unwrap().as_slice());
            if stage <= 1 || stage == 3 {
                let sk = key(1, 2, &authority);
                let agent = Agent::new(&board, &url, &sk, b"test", &path).unwrap();
                if stage == 3 {
                    assert!(agent.decrypt().unwrap());
                } else {
                    assert_eq!(agent.join(|_| true).unwrap(), stage == 1);
                }
            }
            if stage == 1 {
                for (i, (hex, _)) in rules::VOTER_KEYS.iter().take(2).enumerate() {
                    let receipt = path.with_extension("vote");
                    vote(&board, &account(hex), &[i as u16], &receipt).unwrap();
                    std::fs::remove_file(receipt).unwrap();
                }
            }
            if stage < 2 {
                return Value::Null;
            }
            let signer = account(rules::VERIFIER_KEYS[0].0);
            let action = match stage {
                2 => {
                    assert!(verify(&board, &url, Action::Verify).is_err());
                    let outsider = account(rules::VOTER_KEYS[0].0);
                    assert!(verify(&board, &url, Action::AttestTally(&outsider)).is_err());
                    Action::AttestTally(&signer)
                }
                3 => Action::AttestResult(&signer),
                4 => Action::Verify,
                _ => unreachable!(),
            };
            verify(&board, &url, action).unwrap()
        })
        .await
        .unwrap()
    };
    step(0).await;
    tokio::time::timeout(Duration::from_secs(180), async {
        while c.board.phase().await.unwrap() == Phase::Locked {
            coordinator.reconcile_starting(attempt).await.unwrap();
        }
    })
    .await
    .unwrap();
    step(1).await;
    c.now.store(end + 1, Ordering::SeqCst);
    tick.tick().await.unwrap();
    c.board
        .post_verification(rules::batch(&[
            (0, BallotStatus::Verified, 0),
            (1, BallotStatus::Verified, 0),
        ]))
        .await
        .unwrap();
    let worker = Scheduler::new(
        db.clone(),
        lifecycle.clone(),
        c.clock.clone(),
        Arc::new(
            Finishing::new(db.clone(), lifecycle, coordinator).with_tally_checks(true, || true),
        ),
    );
    for _ in 0..3 {
        worker.tick().await.unwrap();
    }
    let tally = step(2).await;
    assert_eq!(tally["counted"], 2);
    let peer = &*c.cast.verifiers[1];
    signed_attestation(
        &c.board,
        peer,
        AttestationSubject::Tally,
        serde_json::from_value(tally["tally_hash"].clone()).unwrap(),
    )
    .await;
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    let result = step(3).await;
    signed_attestation(
        &c.board,
        peer,
        AttestationSubject::Result,
        serde_json::from_value(result["result_hash"].clone()).unwrap(),
    )
    .await;
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    assert_eq!(c.board.phase().await.unwrap(), Phase::Finished);
    std::fs::remove_file(path).unwrap();
    let audit = step(4).await;
    assert_eq!(audit["insecure_dev"], true);
    assert_eq!(audit["counts"], serde_json::json!([1, 1]));
    assert_eq!(audit["result_hash"], result["result_hash"]);
    assert_eq!(audit["tally_hash"], tally["tally_hash"]);
    server.abort();
}
