use std::sync::atomic::AtomicBool;

use tokio::sync::Notify;

use super::*;

async fn seed(e: &ElectionFixture, voter: usize, ct: &[u8]) -> B256 {
    e.ceremony
        .board
        .submit_ballot(e.submission(voter, ct))
        .await
        .unwrap();
    keccak256(ct)
}

async fn status(app: &Router, e: &ElectionFixture, leaf: B256) -> Value {
    let (code, body) = common::fetch(app, &format!("{}/{leaf}", e.uri())).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.is_array(), "{body}");
    body
}

async fn final_records(e: &ElectionFixture) -> Vec<(u64, BallotStatus, u64)> {
    let mut records = Vec::new();
    for entry in e.ceremony.log().await {
        if entry.kind == u8::from(BoardEntryKind::BallotVerification) {
            let batch = BallotVerification::abi_decode(&entry.payload).unwrap();
            records.extend(
                batch
                    .indices
                    .into_iter()
                    .zip(batch.statuses)
                    .zip(batch.witnesses)
                    .map(|((index, status), witness)| {
                        (index, BallotStatus::try_from(status).unwrap(), witness)
                    }),
            );
        }
    }
    records.sort_unstable_by_key(|record| record.0);
    records
}

/// [BS-19] [BS-25] [BT-09] [DF-03] [SM-03] [SM-04] [SM-36] The worker verifies a
/// valid ballot in Open and rejects a proof for the wrong leaf and a nonconformant list.
/// The status route agrees with the signed log and is scoped to both attempt and leaf.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #41"]
async fn worker_verifies_and_rejects_with_attempt_scoped_statuses(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let ct = e.ciphertext(VOTER);
    let hash = seed(&e, VOTER, &ct).await;
    let pending = status(&app, &e, e.voter(VOTER)).await;
    assert_eq!(
        pending,
        json!([{"index": 0, "payload_hash": hash, "status": "pending", "reject_reason": null}])
    );

    let wrong_leaf_hash = seed(&e, 1, &ct).await;
    let wrong_shape_hash = seed(&e, 2, &e.wrong_shape(2)).await;
    let worker = e.worker();
    worker.tick().await.unwrap();
    assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Open);

    let records = final_records(&e).await;
    assert_eq!(records.len(), 3);
    assert_eq!(records[0], (0, BallotStatus::Verified, 0));
    assert_eq!((records[1].0, records[1].1), (1, BallotStatus::Rejected));
    assert_eq!((records[2].0, records[2].1), (2, BallotStatus::Rejected));
    let verified = status(&app, &e, e.voter(VOTER)).await;
    assert_eq!(
        verified,
        json!([{"index": 0, "payload_hash": hash, "status": "verified", "reject_reason": null}])
    );
    let mirror = e.mirror().await;
    assert_eq!(
        mirror[0],
        (
            0,
            e.voter(VOTER).to_vec(),
            hash.to_vec(),
            "verified".into(),
            None
        )
    );
    for (index, payload_hash) in [(1, wrong_leaf_hash), (2, wrong_shape_hash)] {
        let reason = records[index].2.to_string();
        let record = status(&app, &e, e.voter(index)).await;
        assert_eq!(
            record,
            json!([{"index": index, "payload_hash": payload_hash, "status": "rejected", "reject_reason": reason}])
        );
        assert_eq!(
            mirror[index],
            (
                index as i64,
                e.voter(index).to_vec(),
                payload_hash.to_vec(),
                "rejected".into(),
                Some(reason)
            )
        );
    }
    let absent = status(&app, &e, B256::repeat_byte(0x12)).await;
    assert_eq!(absent, json!([]));

    let final_state = e.snapshot().await;
    worker.tick().await.unwrap();
    e.worker().tick().await.unwrap();
    assert_eq!(e.snapshot().await, final_state);

    // Give the same leaf its own record on a different attempt.
    let other = ElectionFixture::open(&db, 2).await;
    let other_hash = seed(&other, VOTER, &other.ciphertext(VOTER)).await;
    assert_ne!(other_hash, hash);
    assert_eq!(
        status(&app, &other, e.voter(VOTER)).await,
        json!([{"index": 0, "payload_hash": other_hash, "status": "pending", "reject_reason": null}])
    );
    assert_eq!(status(&app, &e, e.voter(VOTER)).await, verified);
}

/// [BS-19] [BS-24] [DF-05] [DF-23] A failed cold key fetch and unavailable, short or
/// hash-mismatched payload reads remain pending. The verifier never sees these payloads.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #41"]
async fn worker_checks_references_before_using_bytes_and_retries(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    seed(&e, VOTER, &e.ciphertext(VOTER)).await;
    let pending = e.snapshot().await;

    let k = keys();
    e.ceremony.artifacts.set(&k.publication.evk.uri, vec![]);
    let worker = e.worker();
    let _ = worker.tick().await;
    assert_eq!(e.snapshot().await, pending);
    e.ceremony
        .artifacts
        .set(&k.publication.evk.uri, vec![k.evk.clone()]);

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let worker = worker.with_probe({
        let calls = verify_calls.clone();
        Arc::new(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
        })
    });
    for read in ["missing", "short", "wrong hash"] {
        let bad = e
            .worker()
            .with_fetch(Arc::new(move |ballot| {
                Box::pin(async move {
                    match read {
                        "missing" => {
                            Err(ApiError::ServiceUnavailable("fixture fetch failed".into()))
                        }
                        "short" => Ok(ballot.payload.slice(1..)),
                        _ => {
                            let mut bytes = ballot.payload.to_vec();
                            bytes[0] ^= 1;
                            Ok(bytes.into())
                        }
                    }
                })
            }))
            .with_probe({
                let calls = verify_calls.clone();
                Arc::new(move |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                })
            });
        let _ = bad.tick().await;
        assert_eq!(e.snapshot().await, pending, "{read}");
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0, "{read}");
    }
    worker.tick().await.unwrap();
    assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(final_records(&e).await, [(0, BallotStatus::Verified, 0)]);
}

/// [BS-19] [BS-24] [SM-36] A controlled unwind while checking one ballot produces one
/// rejection, and the other ballot is still finalized.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #41"]
async fn worker_isolates_a_ballot_unwind(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    seed(&e, VOTER, &e.ciphertext(VOTER)).await;
    seed(&e, 1, &e.ciphertext(1)).await;
    let target = e.voter(VOTER);
    let worker = e.worker().with_probe(Arc::new(move |leaf| {
        assert_ne!(leaf, target, "controlled ballot unwind");
    }));
    worker.tick().await.unwrap();
    let records = final_records(&e).await;
    assert_eq!(records.len(), 2);
    assert_eq!((records[0].0, records[0].1), (0, BallotStatus::Rejected));
    assert_eq!(records[1], (1, BallotStatus::Verified, 0));
    let before = e.snapshot().await;
    worker.tick().await.unwrap();
    assert_eq!(e.snapshot().await, before);
}

/// [BS-19] [SM-36] Finish one ballot after a worker has fetched its pending batch.
/// Its stale verdict cannot replace the committed status or lose the other pending ballot.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #41"]
async fn worker_recovers_from_a_stale_batch(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    seed(&e, VOTER, &e.ciphertext(VOTER)).await;
    seed(&e, 1, &e.ciphertext(1)).await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let held = Arc::new(AtomicBool::new(false));
    let worker = e.worker().with_fetch({
        let entered = entered.clone();
        let release = release.clone();
        Arc::new(move |ballot| {
            let (entered, release, held) = (entered.clone(), release.clone(), held.clone());
            Box::pin(async move {
                if ballot.index == 0 && !held.swap(true, Ordering::SeqCst) {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(ballot.payload)
            })
        })
    });
    let first = tokio::spawn(async move { worker.tick().await });
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("worker did not fetch the pending ballot");
    let competing_verdict = rules::batch(&[(0, BallotStatus::Rejected, rules::REASON)]);
    tokio::time::timeout(
        Duration::from_secs(5),
        e.ceremony.board.post_verification(competing_verdict),
    )
    .await
    .expect("worker held the board lock over verification")
    .unwrap();
    release.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(90), first)
        .await
        .expect("worker did not finish")
        .unwrap();
    e.worker().tick().await.unwrap();
    assert_eq!(
        final_records(&e).await,
        [
            (0, BallotStatus::Rejected, rules::REASON),
            (1, BallotStatus::Verified, 0)
        ]
    );
    let before = e.snapshot().await;
    e.worker().tick().await.unwrap();
    assert_eq!(e.snapshot().await, before);
}

/// [BS-19] [BS-24] The Closed worker accepts a verdict exactly at the verification deadline,
/// cannot post it one second late and leaves the scheduler's timeout path available.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #41"]
async fn worker_respects_closed_deadline_and_scheduler_timeout(db: PgPool) {
    for delay in [0, 1] {
        let e = ElectionFixture::open(&db, 2).await;
        seed(&e, VOTER, &e.ciphertext(VOTER)).await;
        e.at(e.end + 1);
        e.lifecycle
            .run(e.ceremony.attempt, Edge::Close, Actor::Core)
            .await
            .unwrap();
        assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Closed);
        e.at(e.end + VERIFY_WINDOW + delay);
        let closed = e.snapshot().await;
        let result = e.worker().tick().await;
        if delay == 0 {
            result.unwrap();
            assert_eq!(final_records(&e).await, [(0, BallotStatus::Verified, 0)]);
            e.scheduler.tick().await.unwrap();
            assert_eq!(
                outcome(&db, e.ceremony.attempt).await,
                ("finishing".into(), None)
            );
        } else {
            assert_eq!(e.snapshot().await, closed);
            e.scheduler.tick().await.unwrap();
            assert_board_state(
                &db,
                e.ceremony.attempt,
                &e.ceremony.board,
                AttemptState::Failed,
                Phase::Failed,
                Some(VERIFICATION_TIMEOUT),
            )
            .await;
            assert!(final_records(&e).await.is_empty());
        }
    }
}
