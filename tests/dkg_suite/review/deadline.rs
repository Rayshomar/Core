use super::super::*;
use super::admission::use_off_chain_storage;
use tokio::sync::Notify;

#[derive(Debug, Default)]
struct StalledStore {
    store: Store,
    stalled: Notify,
    stalled_fetches: AtomicUsize,
}

impl Artifacts for StalledStore {
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>> {
        if reference.uri == URI {
            self.stalled_fetches.fetch_add(1, Ordering::SeqCst);
            self.stalled.notify_one();
            return stream::pending().boxed();
        }
        self.store.fetch(reference)
    }

    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>> {
        self.store.upload(bytes)
    }
}

/// #155. [KG-12] [DF-06], BA-16. Two pending remote transfers cannot consume the
/// scheduler's capacity for signing a third attempt's incomplete-round Abort.
#[sqlx::test(migrations = "db/migrations")]
async fn expired_third_round_aborts_while_two_fetches_are_stalled(db: PgPool) {
    let first = Ceremony::new(&db).await;
    let second = Ceremony::new(&db).await;
    let third = Ceremony::new(&db).await;
    for c in [&first, &second, &third] {
        use_off_chain_storage(c).await;
    }
    let store = Arc::new(StalledStore::default());
    let signer = first.cast.f.operator.clone();
    let coordinator = Arc::new(Coordinator::new(
        db.clone(),
        signer.clone(),
        first.clock.clone(),
        first.custody(),
        Arc::new(ShortDkg),
        store.clone(),
    ));
    let lifecycle = Lifecycle::no_chain_with_dkg(
        db.clone(),
        signer,
        B256::ZERO,
        first.clock.clone(),
        coordinator,
    );
    for c in [&first, &second, &third] {
        lifecycle
            .run(c.attempt, Edge::Start, Actor::Core)
            .await
            .unwrap();
    }
    for c in [&first, &second] {
        let params = c.params().await;
        let (_, approval) = c.approval(&params, &ShortDkg, Who::K1);
        let entry = c.entry(&params, &approval, true);
        c.board
            .post_dkg_message(entry.clone(), c.cast.f.by(Who::K1, &entry))
            .await
            .unwrap();
    }
    let scheduler = Scheduler::new(
        db.clone(),
        lifecycle,
        first.clock.clone(),
        Arc::new(NoTally),
    );
    let (shutdown, shutdown_rx) = watch::channel(false);
    let running = tokio::spawn(scheduler.run(Duration::from_millis(25), shutdown_rx));
    tokio::time::timeout(Duration::from_secs(3), async {
        while store.stalled_fetches.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both Starting workers did not reach artifact I/O");
    first
        .now
        .store(first.start + ROUND_SECS + 1, Ordering::SeqCst);
    wait_for_state(
        &db,
        third.attempt,
        AttemptState::Failed,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(third.board.phase().await.unwrap(), Phase::Failed);
    assert!(
        transitions(&third.log().await).any(|(_, t)| t.action == u8::from(TransitionAction::Abort))
    );
    assert_eq!(store.stalled_fetches.load(Ordering::SeqCst), 2);
    shutdown.send(true).unwrap();
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}

/// [KG-12] [DF-06] An election closes on schedule while another attempt waits for an
/// authority artifact and the incomplete ceremony aborts after its own deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn stalled_dkg_does_not_delay_another_elections_close(db: PgPool) {
    let c = Ceremony::new(&db).await;
    use_off_chain_storage(&c).await;
    let store = Arc::new(StalledStore::default());
    let signer = c.cast.f.operator.clone();
    let coordinator = Arc::new(Coordinator::new(
        db.clone(),
        signer.clone(),
        c.clock.clone(),
        c.custody(),
        Arc::new(ShortDkg),
        store.clone(),
    ));
    let boards: Boards = {
        let db = db.clone();
        let clock = c.clock.clone();
        let signer = signer.clone();
        Arc::new(move |attempt| {
            Arc::new(DbBoard::with_clock(
                db.clone(),
                signer.clone(),
                attempt,
                clock.clone(),
            ))
        })
    };
    let managed = Lifecycle::new(
        db.clone(),
        boards,
        coordinator.clone(),
        signer.address(),
        B256::ZERO,
    );
    managed
        .run(c.attempt, Edge::Start, Actor::Core)
        .await
        .unwrap();
    let params = c.params().await;
    let (_, approval) = c.approval(&params, &ShortDkg, Who::K1);
    let entry = c.entry(&params, &approval, true);

    let (closing, voter) = registered_election(&db, &c.cast, 1).await;
    let close_at = c.start + ROUND_SECS;
    sqlx::query(
        "UPDATE election SET start_at = to_timestamp($2::bigint), end_at = to_timestamp($3::bigint)
         WHERE current_attempt_id = $1",
    )
    .bind(Uuid::from(closing))
    .bind(c.start)
    .bind(close_at)
    .execute(&db)
    .await
    .unwrap();
    let unmanaged =
        Lifecycle::no_chain_with_clock(db.clone(), signer.clone(), B256::ZERO, c.clock.clone());
    unmanaged
        .run(closing, Edge::Start, Actor::Core)
        .await
        .unwrap();
    let closing_board = DbBoard::with_clock(db.clone(), signer, closing, c.clock.clone());
    closing_board.publish_keys(fixtures::keys()).await.unwrap();
    unmanaged
        .run(closing, Edge::Unlock, Actor::Core)
        .await
        .unwrap();
    submit_frozen_ballot(&db, &closing_board, voter, &c.cast).await;

    c.board
        .post_dkg_message(entry.clone(), c.cast.f.by(Who::K1, &entry))
        .await
        .unwrap();
    let scheduler = Scheduler::new(db.clone(), managed, c.clock.clone(), Arc::new(NoTally));
    let (shutdown, shutdown_rx) = watch::channel(false);
    let running = tokio::spawn(scheduler.run(Duration::from_millis(25), shutdown_rx));
    tokio::time::timeout(Duration::from_secs(3), store.stalled.notified())
        .await
        .unwrap();

    c.now.store(close_at + 1, Ordering::SeqCst);
    wait_for_state(&db, closing, AttemptState::Stopped, Duration::from_secs(3)).await;
    wait_for_state(
        &db,
        c.attempt,
        AttemptState::Failed,
        Duration::from_secs(12),
    )
    .await;
    assert_eq!(c.board.phase().await.unwrap(), Phase::Failed);
    assert_eq!(closing_board.phase().await.unwrap(), Phase::Closed);
    shutdown.send(true).unwrap();
    running.await.unwrap();
}

async fn wait_for_state(db: &PgPool, attempt: AttemptId, state: AttemptState, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        let state = state.to_string();
        while outcome(db, attempt).await.0 != state {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

/// [KG-12] [DF-06], BA-16. Startup leaves a pending artifact fetch to the scheduler,
/// which can close another election while the fetch remains pending.
#[sqlx::test(migrations = "db/migrations")]
async fn restart_closes_an_overdue_election_during_a_stalled_dkg_fetch(db: PgPool) {
    let c = Ceremony::new(&db).await;
    use_off_chain_storage(&c).await;
    let (_, original, _) = c.process(Arc::new(ShortDkg));
    original
        .run(c.attempt, Edge::Start, Actor::Core)
        .await
        .unwrap();
    let params = c.params().await;
    let (_, approval) = c.approval(&params, &ShortDkg, Who::K1);
    let entry = c.entry(&params, &approval, true);
    c.board
        .post_dkg_message(entry.clone(), c.cast.f.by(Who::K1, &entry))
        .await
        .unwrap();
    drop(original);

    let (closing, voter) = registered_election(&db, &c.cast, 1).await;
    sqlx::query(
        "UPDATE election SET start_at = to_timestamp($2::bigint),
         end_at = to_timestamp($3::bigint) WHERE current_attempt_id = $1",
    )
    .bind(Uuid::from(closing))
    .bind(c.start)
    .bind(c.start + 1)
    .execute(&db)
    .await
    .unwrap();
    let signer = c.cast.f.operator.clone();
    let unmanaged =
        Lifecycle::no_chain_with_clock(db.clone(), signer.clone(), B256::ZERO, c.clock.clone());
    unmanaged
        .run(closing, Edge::Start, Actor::Core)
        .await
        .unwrap();
    let closing_board = DbBoard::with_clock(db.clone(), signer.clone(), closing, c.clock.clone());
    closing_board.publish_keys(fixtures::keys()).await.unwrap();
    unmanaged
        .run(closing, Edge::Unlock, Actor::Core)
        .await
        .unwrap();
    submit_frozen_ballot(&db, &closing_board, voter, &c.cast).await;
    c.at(2);

    let store = Arc::new(StalledStore::default());
    let coordinator = Arc::new(Coordinator::new(
        db.clone(),
        signer.clone(),
        c.clock.clone(),
        c.custody(),
        Arc::new(ShortDkg),
        store.clone(),
    ));
    let restarted =
        Lifecycle::no_chain_with_dkg(db.clone(), signer, B256::ZERO, c.clock.clone(), coordinator);
    tokio::time::timeout(Duration::from_secs(3), restarted.reconcile_at_startup())
        .await
        .expect("startup must return without waiting on the store")
        .unwrap();
    assert_eq!(closing_board.phase().await.unwrap(), Phase::Open);

    let (shutdown, shutdown_rx) = watch::channel(false);
    let scheduler = Scheduler::new(db.clone(), restarted, c.clock.clone(), Arc::new(NoTally));
    let running = tokio::spawn(scheduler.run(Duration::from_millis(25), shutdown_rx));
    tokio::time::timeout(Duration::from_secs(3), store.stalled.notified())
        .await
        .expect("scheduler must resume the Starting attempt");
    wait_for_state(&db, closing, AttemptState::Stopped, Duration::from_secs(3)).await;
    assert_eq!(closing_board.phase().await.unwrap(), Phase::Closed);
    assert_eq!(c.board.phase().await.unwrap(), Phase::Locked);
    assert_eq!(session(&db, c.attempt).await.2, 0);
    shutdown.send(true).unwrap();
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}
