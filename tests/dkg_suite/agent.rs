//! Authority through Core's HTTP router, including a restart after posting round zero.
use super::*;
use axum::{extract::Query, routing::post};
use dkg::insecure_dev::InsecureDev;
use protocol::credential::Credential;
use protocol::fhe::{ElectionContext, read_evk};
use protocol::sealed_secret::{Kind, SealedSecret};
use rayshomar_cli::{HttpBoard, agent::Agent};
use rayshomar_core::elections::transitions::DkgHook;
use rayshomar_core::workers::finishing::Finishing;

/// [KG-06] [KG-07] [KG-08] [KG-10] [KG-13] [SM-13] [SM-26] [SM-27]
/// [TD-06] [TD-07] [TD-08] [TD-09] [TD-10] [TD-11] [SM-15]
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #44"]
async fn authority_approves_resumes_and_posts_after_core(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let attempt = c.attempt;
    let election = election_of(&db, attempt.into()).await;
    sqlx::query("UPDATE election SET start_at = now() - interval '1 hour', end_at = now() - interval '1 minute' WHERE id = $1")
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
            store.chunks.lock().unwrap()[&format!("ipfs://{}", q["arg"])][0].clone()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let operator = c.cast.f.operator.address();
    let path = std::env::temp_dir().join(format!("{attempt}.agent"));
    let mut secret = vec![1, 2];
    secret.extend_from_slice(&c.cast.f.p256.to_bytes());
    let sealed =
        SealedSecret::seal(Kind::SigningKey, Default::default(), b"test", &secret).unwrap();
    let config_hash = params.config_hash;
    let fingerprints: Vec<_> = params
        .parties
        .iter()
        .map(|p| {
            Credential::new(p.kind.try_into().unwrap(), &p.credential)
                .unwrap()
                .fingerprint()
        })
        .collect();
    let step = async |stage: u8| {
        let url = url.clone();
        let path = path.clone();
        let key = signing::SigningKey::unlock(&sealed, b"test").unwrap();
        let fingerprints = fingerprints.clone();
        tokio::task::spawn_blocking(move || {
            let board = HttpBoard::new(&url, common::TOKEN, attempt, operator).unwrap();
            let agent = Agent::new(&board, &url, &key, b"test", &path).unwrap();
            match stage {
                0 => {
                    assert!(agent.join(|_| false).is_err());
                    assert!(!path.exists());
                    assert!(
                        !agent
                            .join(|review| {
                                assert_eq!(review["config_hash"], serde_json::json!(config_hash));
                                assert_eq!(review["fingerprints"], serde_json::json!(fingerprints));
                                assert_eq!(review["parameters"]["candidates"], 2);
                                assert_eq!(review["q"], 2);
                                assert_eq!(review["min_counted"], 1);
                                true
                            })
                            .unwrap()
                    );
                    let bytes = std::fs::read(path).unwrap();
                    let snapshot = SealedSecret::from_bytes(&bytes).unwrap();
                    assert!(snapshot.open(Kind::DecryptionShare, b"wrong").is_err());
                }
                1 => assert!(!agent.join(|_| panic!("second approval")).unwrap()),
                2 => assert!(agent.join(|_| panic!("lost approval")).unwrap()),
                3 => assert!(!agent.decrypt().unwrap()),
                4 => assert!(agent.decrypt().unwrap()),
                _ => unreachable!(),
            }
        })
        .await
        .unwrap();
    };
    step(0).await;
    step(1).await;
    assert_eq!(messages(&c.log().await, 0).len(), 3);
    tokio::time::timeout(Duration::from_secs(180), async {
        while c.board.phase().await.unwrap() == Phase::Locked {
            coordinator.reconcile_starting(attempt).await.unwrap();
        }
    })
    .await
    .unwrap();
    step(2).await;
    let config = c.configuration().await.config;
    let log = c.log().await;
    let publication = transitions(&log)
        .find(|(_, t)| t.action == u8::from(TransitionAction::PublishKeys))
        .unwrap()
        .1;
    let keys = PublishedKeys::abi_decode(&publication.data).unwrap();
    let ctx = ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: attempt.board_id(),
        attempt: 0,
        ballot_type: config.ballotTypeId,
        params_hash: config.ballotParams.hash,
        ek_hash: keys.ek.hash,
        crs_hash: keys.crs.hash,
        evk_hash: keys.evk.hash,
        tfhe_params: TfheParams::V1,
        revote_policy: config.revotePolicy,
        storage_strategy: config.storageStrategy,
        tally_width: config.tallyWidth,
    };
    let evk = c.artifacts.chunks.lock().unwrap()[&keys.evk.uri][0].clone();
    let (payload, hash) =
        protocol::finishing::zero_tally(&ctx, 2, &read_evk(&ctx, &evk).unwrap()).unwrap();
    let voter: Uuid = sqlx::query_scalar(
        "SELECT id FROM participant WHERE election_id = $1 AND external_id = 'v1'",
    )
    .bind(election)
    .fetch_one(&db)
    .await
    .unwrap();
    submit_frozen_ballot(&db, &c.board, voter, &c.cast).await;
    c.now.store(end + 1, Ordering::SeqCst);
    tick.tick().await.unwrap();
    c.board
        .post_verification(rules::batch(&[(0, BallotStatus::Verified, 0)]))
        .await
        .unwrap();
    tick.tick().await.unwrap();
    c.board
        .post_tally(CipherTally {
            cipherTally: reference(&payload, false),
            cipherTallyBytes: payload,
            ..rules::tally(1)
        })
        .await
        .unwrap();
    for verifier in &c.cast.verifiers[..2] {
        signed_attestation(&c.board, &**verifier, AttestationSubject::Tally, hash).await;
        step(3).await;
    }
    let worker = Scheduler::new(
        db.clone(),
        lifecycle.clone(),
        c.clock.clone(),
        Arc::new(Finishing::new(db.clone(), lifecycle, coordinator)),
    );
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    step(4).await;
    let partials: Vec<_> = c
        .log()
        .await
        .iter()
        .filter(|e| e.kind == u8::from(BoardEntryKind::PartialDecryption))
        .map(|e| {
            PartialDecryption::abi_decode_validate(&e.payload)
                .unwrap()
                .leaf
        })
        .collect();
    assert_eq!(
        partials,
        [
            B256::ZERO,
            params.parties.iter().find(|p| p.kind == 1).unwrap().leaf
        ]
    );
    server.abort();
    std::fs::remove_file(path).unwrap();
}
