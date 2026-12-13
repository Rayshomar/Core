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

fn proof_gate() -> (
    Arc<Notify>,
    std::sync::mpsc::Sender<()>,
    impl Fn() + Send + Sync + 'static,
) {
    let entered = Arc::new(Notify::new());
    let (release, held) = std::sync::mpsc::channel();
    let held = std::sync::Mutex::new(held);
    let gate = {
        let entered = entered.clone();
        move || {
            entered.notify_one();
            held.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        }
    };
    (entered, release, gate)
}

/// [BS-19] A Closed attempt's queued proof gets the slot ahead of more intake for an Open attempt.
#[sqlx::test(migrations = "db/migrations")]
async fn worker_gets_the_next_proof_slot_ahead_of_intake(db: PgPool) {
    let open = ElectionFixture::open(&db, 2).await;
    let closed = ElectionFixture::open(&db, 2).await;
    // Exercise competition for the proof slot with the large EvK already loaded.
    closed
        .coordinator
        .evaluation_key(closed.ceremony.attempt)
        .await
        .unwrap();
    seed(&closed, VOTER, &closed.ciphertext(VOTER)).await;
    closed.at(closed.end + VERIFY_WINDOW - 1);
    closed
        .lifecycle
        .run(closed.ceremony.attempt, Edge::Close, Actor::Core)
        .await
        .unwrap();
    assert_eq!(closed.ceremony.board.phase().await.unwrap(), Phase::Closed);

    let (intake_entered, release_intake, hold_intake) = proof_gate();
    let worker_started = Arc::new(AtomicBool::new(false));
    open.coordinator.set_ballot_intake_probe({
        let first_leaf = open.voter(VOTER);
        let worker_started = worker_started.clone();
        move |leaf| {
            if leaf == first_leaf {
                hold_intake();
            } else {
                assert!(
                    worker_started.load(Ordering::SeqCst),
                    "later intake took the worker's turn"
                );
            }
        }
    });
    let app = open.app().await;
    let first_ballot = open.submission(VOTER, &open.ciphertext(VOTER));
    let first = tokio::spawn(post_signed(app.clone(), open.uri(), first_ballot));
    tokio::time::timeout(Duration::from_secs(30), intake_entered.notified())
        .await
        .unwrap();

    let seen = Arc::new(Notify::new());
    let worker = closed
        .worker()
        .with_fetch({
            let seen = seen.clone();
            Arc::new(move |ballot| {
                seen.notify_one();
                Box::pin(async move { Ok(ballot.payload) })
            })
        })
        .with_probe(Arc::new(move |_| {
            worker_started.store(true, Ordering::SeqCst)
        }));
    let pass = tokio::spawn(async move { worker.tick().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(30), seen.notified())
        .await
        .unwrap();

    let waiting = Arc::new(tokio::sync::Semaphore::new(0));
    let (retry, _) = tokio::sync::watch::channel(false);
    let mut later = Vec::new();
    for voter in [1, 2] {
        let mut released = retry.subscribe();
        let waiting = waiting.clone();
        let app = app.clone();
        let uri = open.uri();
        let ballot = open.submission(voter, &open.ciphertext(voter));
        later.push(tokio::spawn(async move {
            let (code, body) = post_signed(app.clone(), uri.clone(), ballot.clone()).await;
            assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            waiting.add_permits(1);
            released.changed().await.unwrap();
            loop {
                let (code, body) = post_signed(app.clone(), uri.clone(), ballot.clone()).await;
                if code != StatusCode::SERVICE_UNAVAILABLE {
                    assert_eq!(code, StatusCode::CREATED, "{body}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
    }
    let _waiting = tokio::time::timeout(Duration::from_secs(20), waiting.acquire_many(2))
        .await
        .unwrap()
        .unwrap();
    retry.send(true).unwrap();
    release_intake.send(()).unwrap();

    tokio::time::timeout(Duration::from_secs(30), pass)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        final_records(&closed).await,
        [(0, BallotStatus::Verified, 0)]
    );
    let entry = closed.ceremony.log().await.pop().unwrap();
    assert!(entry.timestamp <= (closed.end + VERIFY_WINDOW) as u64);
    assert_eq!(first.await.unwrap().0, StatusCode::CREATED);
    for request in later {
        tokio::time::timeout(Duration::from_secs(30), request)
            .await
            .unwrap()
            .unwrap();
    }
}

async fn post_signed(app: Router, uri: String, ballot: BallotSubmission) -> (StatusCode, Value) {
    let body = serde_json::to_value(ballot).unwrap();
    common::call(&app, "POST", &uri, None, Some(&body)).await
}

/// [BS-19] [BS-24] A proof that completes before cutoff is committed even when the next
/// valid proof in the page is still running at cutoff.
#[sqlx::test(migrations = "db/migrations")]
async fn worker_flushes_the_first_verdict_while_the_second_proof_is_held(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    seed(&e, VOTER, &e.ciphertext(VOTER)).await;
    seed(&e, 1, &e.ciphertext(1)).await;
    let cutoff = e.end + VERIFY_WINDOW;
    e.at(cutoff - 2);
    e.lifecycle
        .run(e.ceremony.attempt, Edge::Close, Actor::Core)
        .await
        .unwrap();

    let (entered, release, hold) = proof_gate();
    let second = e.voter(1);
    let worker = e.worker().with_probe(Arc::new(move |leaf| {
        if leaf == second {
            hold();
        }
    }));
    let pass = tokio::spawn(async move { worker.tick().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(20), entered.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if e.mirror().await[0].3 == "verified" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first verdict was held by the second proof");
    let entry = e.ceremony.log().await.pop().unwrap();
    assert!(entry.timestamp < cutoff as u64);
    assert_eq!(final_records(&e).await, [(0, BallotStatus::Verified, 0)]);

    e.at(cutoff + 1);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), pass)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_records(&e).await, [(0, BallotStatus::Verified, 0)]);
    assert_eq!(e.mirror().await[1].3, "on_chain");
}

/// [BS-19] The committed ballot wakes the worker after an empty pass even when a scheduler
/// interval would span the entire verification window.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_wakes_the_background_verifier_before_the_next_scheduler_tick(db: PgPool) {
    const WINDOW: u64 = 11;
    let e = ElectionFixture::open_with_verification_window(&db, 2, WINDOW as i32).await;
    let scheduler_every = Duration::from_secs(3600);
    let scheduler = Scheduler::new(
        db.clone(),
        e.lifecycle.clone(),
        e.ceremony.clock.clone(),
        Arc::new(NoTally),
    );
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let scheduler = tokio::spawn(scheduler.run(scheduler_every, stopped.clone()));
    let completed = Arc::new(Notify::new());
    let worker = e.worker().with_completed_pass(completed.clone());
    // Hold the recovery poll until after the assertion to exercise the commit wakeup itself.
    e.at(e.end - 1);
    let ballot = e.submission(VOTER, &e.ciphertext(VOTER));
    let app = e.app().await;
    let worker = tokio::spawn(worker.run(scheduler_every, stopped));
    tokio::time::timeout(Duration::from_secs(5), completed.notified())
        .await
        .unwrap();
    assert!(e.mirror().await.is_empty());
    let (code, body) = post_signed(app, e.uri(), ballot).await;
    assert_eq!(code, StatusCode::CREATED, "{body}");
    e.at(e.end);

    tokio::time::timeout(Duration::from_secs(WINDOW), completed.notified())
        .await
        .expect("commit did not wake the verifier within the window");
    assert_eq!(final_records(&e).await, [(0, BallotStatus::Verified, 0)]);
    assert!(e.ceremony.log().await.pop().unwrap().timestamp <= e.end as u64 + WINDOW);
    stop.send(true).unwrap();
    worker.await.unwrap();
    scheduler.await.unwrap();
}

/// [BS-19] [BS-24] A cold key fetch in an earlier Open attempt does not delay a
/// later Closed attempt past its short cutoff. The Open ballot remains retryable.
#[sqlx::test(migrations = "db/migrations")]
async fn worker_verifies_a_closed_attempt_while_an_open_attempt_loads_keys(db: PgPool) {
    const WINDOW: i64 = 11;
    let open = ElectionFixture::open(&db, 2).await;
    let closed = ElectionFixture::open_with_verification_window(&db, 2, WINDOW as i32).await;
    assert!(Uuid::from(open.ceremony.attempt) < Uuid::from(closed.ceremony.attempt));
    assert_eq!(open.ceremony.board.phase().await.unwrap(), Phase::Open);
    seed(&open, VOTER, &open.ciphertext(VOTER)).await;
    let open_pending = open.snapshot().await;
    let closed_ciphertext = closed.ciphertext(VOTER);

    let (entered, release) = open.ceremony.artifacts.hold(&keys().publication.evk.uri);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(open.worker().run(Duration::from_millis(100), stopped));
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("the Open attempt did not start its cold EvK fetch");
    // Both fixtures publish the same EvK. Only the fetch already in progress stays held.
    open.ceremony.artifacts.hold.lock().unwrap().take();

    seed(&closed, VOTER, &closed_ciphertext).await;
    let cutoff = closed.end + WINDOW;
    open.at(cutoff - 1);
    closed.at(cutoff - 1);
    closed
        .lifecycle
        .run(closed.ceremony.attempt, Edge::Close, Actor::Core)
        .await
        .unwrap();
    assert_eq!(closed.ceremony.board.phase().await.unwrap(), Phase::Closed);
    tokio::time::timeout(Duration::from_secs(WINDOW as u64), async {
        while closed.mirror().await[0].3 != "verified" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the Closed attempt did not verify while the Open attempt's EvK fetch was held");

    open.at(cutoff + 1);
    assert_eq!(open.snapshot().await, open_pending);
    assert_eq!(
        final_records(&closed).await,
        [(0, BallotStatus::Verified, 0)]
    );
    assert!(closed.ceremony.log().await.pop().unwrap().timestamp <= cutoff as u64);

    release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), async {
        while open.mirror().await[0].3 != "verified" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the Open ballot did not verify after its EvK became available");
    stop.send(true).unwrap();
    worker.await.unwrap();
}

/// [BS-14] [BS-19] A stalled EvK fetch in one attempt leaves a warm Open attempt's
/// intake free to commit and sign a receipt while the other attempt stays pending.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_accepts_for_a_warm_attempt_during_an_unrelated_key_fetch(db: PgPool) {
    let cold = ElectionFixture::open(&db, 2).await;
    let warm = ElectionFixture::open(&db, 2).await;
    let app = warm.app().await;
    let first = warm.submission(VOTER, &warm.ciphertext(VOTER));
    let (code, body) = post_signed(app.clone(), warm.uri(), first).await;
    assert_eq!(code, StatusCode::CREATED, "{body}");
    warm.worker().tick().await.unwrap();

    seed(&cold, VOTER, &cold.ciphertext(VOTER)).await;
    let pending = cold.snapshot().await;
    let (entered, release) = cold.ceremony.artifacts.hold(&keys().publication.evk.uri);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(cold.worker().run(Duration::from_millis(100), stopped));
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("the Cold attempt did not start its EvK fetch");

    let ballot = warm.submission(1, &warm.ciphertext(1));
    warm.at(warm.end - 1);
    let (code, receipt) =
        tokio::time::timeout(Duration::from_secs(5), post_signed(app, warm.uri(), ballot))
            .await
            .expect("warm intake was held by an unrelated EvK fetch");
    assert_eq!(code, StatusCode::CREATED, "{receipt}");
    let entry = warm.ceremony.log().await.pop().unwrap();
    assert!(entry.timestamp < warm.end as u64);
    assert_eq!(receipt["entry_hash"], json!(entry.entry_hash));
    let signature: Bytes = serde_json::from_value(receipt["signature"].clone()).unwrap();
    assert_eq!(
        recover(eth_signed_message_hash(entry.entry_hash), &signature),
        Some(warm.ceremony.cast.f.operator.address()),
    );
    assert_eq!(cold.snapshot().await, pending);

    stop.send(true).unwrap();
    release.notify_one();
    worker.await.unwrap();
}

/// [BS-19] [BS-24] Three cold attempts share two load slots. A Closed attempt
/// can finalize before its cutoff while an Open attempt's EvK fetch is held.
#[sqlx::test(migrations = "db/migrations")]
async fn worker_bounds_cold_key_loads_while_a_closed_attempt_finalizes(db: PgPool) {
    const WINDOW: i64 = 11;
    let slow = ElectionFixture::open(&db, 2).await;
    let closed = ElectionFixture::open_with_verification_window(&db, 2, WINDOW as i32).await;
    let extra = ElectionFixture::open(&db, 2).await;
    let store = &slow.ceremony.artifacts;
    let uri = &keys().publication.evk.uri;
    let slow_ballot = slow.ciphertext(VOTER);
    let closed_ballot = closed.ciphertext(VOTER);
    let extra_ballot = extra.ciphertext(VOTER);

    let (slow_started, release_slow) = store.hold(uri);
    seed(&slow, VOTER, &slow_ballot).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(slow.worker().run(Duration::from_millis(100), stopped));
    tokio::time::timeout(Duration::from_secs(30), slow_started.notified())
        .await
        .expect("the first load did not start");
    let pending = slow.snapshot().await;

    let (closed_started, release_closed) = store.hold(uri);
    seed(&closed, VOTER, &closed_ballot).await;
    let cutoff = closed.end + WINDOW;
    slow.at(cutoff - 1);
    closed.at(cutoff - 1);
    closed
        .lifecycle
        .run(closed.ceremony.attempt, Edge::Close, Actor::Core)
        .await
        .unwrap();
    assert_eq!(closed.ceremony.board.phase().await.unwrap(), Phase::Closed);
    tokio::time::timeout(Duration::from_secs(30), closed_started.notified())
        .await
        .expect("the blocked load occupied both slots");

    let (extra_started, release_extra) = store.hold(uri);
    // Only the two fetches already in flight have retained the real artifact.
    store.set(uri, Vec::new());
    seed(&extra, VOTER, &extra_ballot).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(350), extra_started.notified())
            .await
            .is_err(),
        "a third cold fetch started while both slots were held"
    );

    release_closed.notify_one();
    tokio::time::timeout(Duration::from_secs(WINDOW as u64), async {
        while closed.mirror().await[0].3 != "verified" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the Closed ballot missed its cutoff while another fetch was held");
    assert!(closed.ceremony.log().await.pop().unwrap().timestamp <= cutoff as u64);
    assert_eq!(slow.snapshot().await, pending);
    tokio::time::timeout(Duration::from_secs(30), extra_started.notified())
        .await
        .expect("the extra attempt did not get the released slot");
    assert_eq!(store.peak_fetches.load(Ordering::SeqCst), 2);

    stop.send(true).unwrap();
    release_slow.notify_one();
    release_extra.notify_one();
    worker.await.unwrap();
}

/// [BS-19] [BS-25] [BT-09] [DF-03] [SM-03] [SM-04] [SM-36] The worker verifies a
/// valid ballot in Open and rejects a proof for the wrong leaf and a nonconformant list.
/// The status route agrees with the signed log and is scoped to both attempt and leaf.
#[sqlx::test(migrations = "db/migrations")]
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
