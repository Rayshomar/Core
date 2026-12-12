//! Native opt-in ceremony with the real TFHE backend and two in-process authorities.

use super::*;
use dkg::insecure_dev::InsecureDev;
use dkg::{ArtifactFetcher, ArtifactRef, Finalized, PublicOutputs, dkg_round_with_publisher};
use protocol::sealed_secret::{KdfParams, Kind, SealedSecret};
use std::sync::atomic::AtomicBool;

const PASSPHRASE: &[u8] = b"native conformance authority";

/// #158. [KG-10] [KG-12] [KG-13] [DF-05] [DF-06] [DF-23] [SM-06] Compare the
/// signed board with independently finalized authority transcripts. Make the share write
/// fail after the last round, restart, and check ordering and worker cache isolation.
#[sqlx::test(migrations = "db/migrations")]
async fn native_ceremony_requires_a_durable_share_and_checked_public_outputs(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let backend = InsecureDev;
    let (_, lifecycle, tick) = c.process(Arc::new(InsecureDev));
    tick.tick().await.unwrap();
    let params = c.params().await;
    let (mut parties, approvals): (Vec<_>, Vec<_>) = [Who::P256, Who::K1]
        .into_iter()
        .map(|who| c.approval(&params, &backend, who))
        .unzip();
    for (who, message) in [Who::P256, Who::K1].into_iter().zip(&approvals) {
        c.post(&params, who, message).await;
    }

    sqlx::query(
        "ALTER TABLE core_secret.dsk_share ADD CONSTRAINT fixture_no_share CHECK (false) NOT VALID",
    )
    .execute(&db)
    .await
    .unwrap();
    // The test observes the board and database after a recoverable storage failure.
    let _ = tick.tick().await;
    let locked_log = c.log().await;
    assert_eq!(messages(&locked_log, 0).len(), 3);
    let dealer = messages(&locked_log, 1);
    assert_eq!(dealer.len(), 4);
    assert!(dealer.iter().all(|message| message.leaf.is_zero()));
    assert_eq!(
        dealer
            .iter()
            .map(|message| message.to)
            .collect::<std::collections::BTreeSet<_>>(),
        [1, 2, 3, BROADCAST].into_iter().collect()
    );
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Starting,
        Phase::Locked,
        None,
    )
    .await;
    assert!(transitions(&locked_log).all(|(_, t)| t.action != u8::from(TransitionAction::Unlock)));

    let (evk_uri, evk) = {
        let stored = c.artifacts.chunks.lock().unwrap();
        assert_eq!(stored.len(), 1);
        let (uri, chunks) = stored.iter().next().unwrap();
        (uri.clone(), Arc::<[u8]>::from(chunks[0].as_ref()))
    };
    let fetch = |reference: &ArtifactRef| {
        assert_eq!(reference.uri, evk_uri);
        assert!(reference.matches(&evk));
        Ok(evk.clone())
    };
    let mut authorities = Vec::new();
    for (who, mut authority) in [Who::P256, Who::K1].into_iter().zip(parties.drain(..)) {
        for round in 0..backend.rounds() {
            let inbox = c.round(&params, &backend, round, authority.party()).await;
            let result = dkg_round_with_publisher(
                &mut authority,
                &backend,
                &inbox,
                &|digest| c.sign(who, digest),
                &|_| panic!("only the Core dealer uploads the EvK"),
            )
            .unwrap();
            if round == 1 {
                assert!(matches!(result, Round::Done));
            }
        }
        authorities.push(backend.finalize(authority, PASSPHRASE, &fetch).unwrap());
    }

    sqlx::query("ALTER TABLE core_secret.dsk_share DROP CONSTRAINT fixture_no_share")
        .execute(&db)
        .await
        .unwrap();
    drop((lifecycle, tick));
    let (_, restarted, tick) = c.process(Arc::new(InsecureDev));
    restarted.reconcile_all().await.unwrap();
    tick.tick().await.unwrap();
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::InProgress,
        Phase::Open,
        None,
    )
    .await;

    let log = c.log().await;
    assert!(
        locked_log
            .iter()
            .zip(&log)
            .all(|(before, after)| before.entry_hash == after.entry_hash)
    );
    assert_eq!(messages(&log, 0).len(), 3);
    assert_eq!(messages(&log, 1).len(), 4);
    let published: Vec<_> = transitions(&log)
        .filter(|(_, t)| t.action == u8::from(TransitionAction::PublishKeys))
        .collect();
    assert_eq!(published.len(), 1);
    let unlocks: Vec<_> = transitions(&log)
        .filter(|(_, t)| t.action == u8::from(TransitionAction::Unlock))
        .collect();
    assert_eq!(unlocks.len(), 1);
    assert!(published[0].0 < unlocks[0].0);
    let keys = PublishedKeys::abi_decode(&published[0].1.data).unwrap();
    assert_eq!(keys.evk.strategy, 3);
    assert_eq!(keys.evk.uri, evk_uri);
    for Finalized {
        public,
        transcript_hash,
        ..
    } in &authorities
    {
        assert_eq!(keys.transcriptHash, *transcript_hash);
        assert!(keys.ek.matches(&public.ek));
        assert!(keys.evk.matches(&public.evk));
        assert!(keys.crs.matches(&public.crs));
        assert_eq!(keys.vks.len(), public.verification_keys.len());
        for (reference, vk) in keys.vks.iter().zip(&public.verification_keys) {
            assert!(reference.matches(vk));
        }
    }
    let shares: Vec<i16> = sqlx::query_scalar(
        "SELECT party_index FROM core_secret.dsk_share
         WHERE attempt_id = $1 AND data IS NOT NULL AND destroyed_at IS NULL",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(shares, [3]);
    let transcript: Vec<u8> = sqlx::query_scalar(
        "SELECT transcript_hash FROM dkg_session WHERE attempt_id = $1 AND status = 'completed'",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(transcript, keys.transcriptHash.as_slice());
    let unlock_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM state_transition WHERE attempt_id = $1 AND from_state = 'starting'
           AND to_state = 'in_progress' AND actor = 'core'",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(unlock_audits, 1);

    // A fresh worker cache loads once even if two callers start together.
    let (worker, worker_lifecycle, _) = c.process(Arc::new(InsecureDev));
    let before = c.artifacts.fetches.load(Ordering::SeqCst);
    let (one, two) = tokio::join!(
        worker.evaluation_key(c.attempt),
        worker.evaluation_key(c.attempt)
    );
    let one = one.unwrap();
    let two = two.unwrap();
    assert!(Arc::ptr_eq(&one, &two));
    assert_eq!(c.artifacts.fetches.load(Ordering::SeqCst), before + 1);
    // [DF-23], T4: a terminal attempt retires its strong worker reference, including a
    // concurrent load that started while the attempt was live.
    let weak = Arc::downgrade(&one);
    drop((one, two));
    let (racing_load, cancelled) = tokio::join!(
        worker.evaluation_key(c.attempt),
        worker_lifecycle.run(c.attempt, Edge::Cancel, Actor::Core)
    );
    drop(racing_load);
    cancelled.unwrap();
    assert!(
        weak.upgrade().is_none(),
        "the worker retained a terminal EvK"
    );
    assert!(worker.evaluation_key(c.attempt).await.is_err());
    let foreign = Ceremony::new(&db).await;
    foreign.initialize_unmanaged().await;
    let mut foreign_keys = keys.clone();
    foreign_keys.evk.hash = B256::repeat_byte(0x4e);
    foreign.board.publish_keys(foreign_keys).await.unwrap();
    foreign.board.unlock().await.unwrap();
    assert!(worker.evaluation_key(foreign.attempt).await.is_err());
    // Reuse the valid TFHE objects to test recovery against the board's published references
    // without generating another server key for each fault.
    let reference_bytes = c.artifacts.chunks.lock().unwrap()[&evk_uri][0].clone();
    check_cancellation_during_published_fetch(&db, &authorities[0], &keys, &reference_bytes).await;
    check_overlapping_finalizers(&db, &authorities[0], &keys, &reference_bytes).await;
    check_published_references(&db, &authorities[0], &keys, &reference_bytes).await;
}

/// #155. [KG-13] [SM-06]. Concurrent ticks spanning final-share storage must converge on
/// one durable share and one Unlock, without appending an Abort for a transient custody gap.
async fn check_overlapping_finalizers(
    db: &PgPool,
    valid: &Finalized,
    keys: &PublishedKeys,
    evk: &Bytes,
) {
    let c = Ceremony::new(db).await;
    let local = Arc::new(ApprovedOutputs {
        public: Arc::new(PublicOutputs {
            ek: valid.public.ek.clone(),
            evk: valid.public.evk.clone(),
            crs: valid.public.crs.clone(),
            verification_keys: valid.public.verification_keys.clone(),
            backend_data: valid.public.backend_data.clone(),
        }),
        transcript: valid.transcript_hash,
        ready: AtomicBool::new(false),
    });
    let (first_worker, _, first) = c.process(local.clone());
    first.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &*local, who);
        c.post(&params, who, &approval).await;
    }
    first.tick().await.unwrap();
    let closed = c.log().await;
    append_publication_fixture(&c, keys, closed.last().unwrap()).await;
    c.artifacts.set(&keys.evk.uri, vec![evk.clone()]);
    local.ready.store(true, Ordering::SeqCst);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    first_worker.set_custody_read_probe(entered.clone(), release.clone());
    let (_, _, second) = c.process(local);
    let first = tokio::spawn(async move { first.tick().await });
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("first finalizer did not read an absent share");
    // The first reader holds a REPEATABLE READ snapshot before the writer replaces the
    // restart snapshot with a durable share. Its second custody read must remain consistent.
    tokio::time::timeout(Duration::from_secs(90), second.tick())
        .await
        .expect("second finalizer did not replace the snapshot")
        .unwrap();
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(120), async {
        first.await.unwrap().unwrap();
    })
    .await
    .expect("concurrent finalization did not converge");
    assert_board_state(
        db,
        c.attempt,
        &c.board,
        AttemptState::InProgress,
        Phase::Open,
        None,
    )
    .await;
    let log = c.log().await;
    assert_eq!(
        transitions(&log)
            .filter(|(_, t)| t.action == u8::from(TransitionAction::Unlock))
            .count(),
        1
    );
    assert_eq!(
        transitions(&log)
            .filter(|(_, t)| t.action == u8::from(TransitionAction::Abort))
            .count(),
        0
    );
    let shares: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(shares, 1);
}

/// [DF-06] [SM-08] BA-15. A stalled published-key fetch cannot hold the attempt lock across
/// cancellation, and a late successful fetch cannot unlock the cancelled board.
async fn check_cancellation_during_published_fetch(
    db: &PgPool,
    valid: &Finalized,
    keys: &PublishedKeys,
    evk: &Bytes,
) {
    let c = Ceremony::new(db).await;
    let local = Arc::new(ApprovedOutputs {
        public: Arc::new(PublicOutputs {
            ek: valid.public.ek.clone(),
            evk: valid.public.evk.clone(),
            crs: valid.public.crs.clone(),
            verification_keys: valid.public.verification_keys.clone(),
            backend_data: valid.public.backend_data.clone(),
        }),
        transcript: valid.transcript_hash,
        ready: AtomicBool::new(false),
    });
    let (_, lifecycle, tick) = c.process(local.clone());
    tick.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &*local, who);
        c.post(&params, who, &approval).await;
    }
    tick.tick().await.unwrap();
    let closed = c.log().await;
    append_publication_fixture(&c, keys, closed.last().unwrap()).await;
    c.artifacts.set(&keys.evk.uri, vec![evk.clone()]);
    let (entered, release) = c.artifacts.hold(&keys.evk.uri);
    local.ready.store(true, Ordering::SeqCst);
    let mut pending = tokio::spawn(async move { tick.tick().await });
    tokio::select! {
        ready = tokio::time::timeout(Duration::from_secs(60), entered.notified()) => {
            ready.expect("finalization did not fetch the published EvK");
        }
        result = &mut pending => panic!("finalization ended before the published fetch: {result:?}"),
    }
    tokio::time::timeout(
        Duration::from_secs(3),
        lifecycle.run(c.attempt, Edge::Cancel, Actor::Core),
    )
    .await
    .expect("cancellation waited for remote key I/O")
    .unwrap();
    release.notify_waiters();
    pending.await.unwrap().unwrap();
    assert_board_state(
        db,
        c.attempt,
        &c.board,
        AttemptState::Cancelled,
        Phase::Cancelled,
        None,
    )
    .await;
    assert_eq!(session(db, c.attempt).await.4, "aborted");
    let secrets_remain: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM core_secret.dkg_snapshot WHERE attempt_id = $1)
             OR EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL)",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(db)
    .await
    .unwrap();
    assert!(!secrets_remain);
    assert!(
        transitions(&c.log().await).all(|(_, t)| t.action != u8::from(TransitionAction::Unlock))
    );
}

struct ApprovedOutputs {
    public: Arc<PublicOutputs>,
    transcript: B256,
    ready: AtomicBool,
}

impl Backend for ApprovedOutputs {
    fn backend_id(&self) -> &str {
        BACKEND
    }

    fn rounds(&self) -> u16 {
        1
    }

    fn finalize(
        &self,
        state: State,
        passphrase: &[u8],
        _: &ArtifactFetcher<'_>,
    ) -> Result<Finalized, dkg::Error> {
        assert!(state.current_round().is_none());
        if !self.ready.load(Ordering::SeqCst) {
            return Err(dkg::Error::Artifact);
        }
        let sealed_dsk = SealedSecret::seal(
            Kind::DecryptionShare,
            KdfParams::default(),
            passphrase,
            b"opaque test share",
        )
        .unwrap();
        Ok(Finalized {
            public: PublicOutputs {
                ek: self.public.ek.clone(),
                evk: self.public.evk.clone(),
                crs: self.public.crs.clone(),
                verification_keys: self.public.verification_keys.clone(),
                backend_data: self.public.backend_data.clone(),
            },
            transcript_hash: self.transcript,
            sealed_dsk,
        })
    }
}

// [KG-13] [DF-05] [DF-06] [DF-23] [SM-08] Permanent discrepancies abort and remove
// secrets. A matching publication can complete as soon as its EvK is available.
async fn check_published_references(
    db: &PgPool,
    valid: &Finalized,
    keys: &PublishedKeys,
    evk: &Bytes,
) {
    let local = Arc::new(ApprovedOutputs {
        public: Arc::new(PublicOutputs {
            ek: valid.public.ek.clone(),
            evk: valid.public.evk.clone(),
            crs: valid.public.crs.clone(),
            verification_keys: valid.public.verification_keys.clone(),
            backend_data: valid.public.backend_data.clone(),
        }),
        transcript: valid.transcript_hash,
        ready: AtomicBool::new(false),
    });
    for fault in [
        "EK",
        "EvK",
        "CRS",
        "unavailable EvK",
        "wrong CRS capacity",
        "none",
    ] {
        let c = Ceremony::new(db).await;
        let candidates = if fault == "wrong CRS capacity" { 3 } else { 2 };
        if candidates != 2 {
            sqlx::query(
                "UPDATE election SET ballot_params = jsonb_set(ballot_params, '{candidates}', '3')
                         WHERE current_attempt_id = $1",
            )
            .bind(Uuid::from(c.attempt))
            .execute(db)
            .await
            .unwrap();
        }
        local.ready.store(false, Ordering::SeqCst);
        let (_, _, tick) = c.process(local.clone());
        tick.tick().await.unwrap();
        let params = c.params_with_candidates(candidates).await;
        for who in [Who::P256, Who::K1] {
            let (_, approval) = c.approval(&params, &*local, who);
            c.post(&params, who, &approval).await;
        }
        tick.tick().await.unwrap();
        let closed = c.log().await;
        assert_eq!(
            transitions(&closed).last().unwrap().1.action,
            u8::from(TransitionAction::CloseDkgRound)
        );
        drop(tick);

        let mut published = keys.clone();
        match fault {
            "EK" => published.ek.hash = B256::repeat_byte(0x71),
            "EvK" => published.evk.hash = B256::repeat_byte(0x72),
            "CRS" => published.crs.hash = B256::repeat_byte(0x73),
            "unavailable EvK" => published.evk.uri = URI.into(),
            "none" | "wrong CRS capacity" => {}
            _ => unreachable!(),
        }
        c.artifacts.set(&keys.evk.uri, vec![evk.clone()]);
        // Model a signed publication already present when a process resumes finalization.
        append_publication_fixture(&c, &published, closed.last().unwrap()).await;
        let signed_publication = c.log().await;
        local.ready.store(true, Ordering::SeqCst);
        let (_, _, restarted) = c.process(local.clone());
        restarted.tick().await.unwrap();

        if fault == "unavailable EvK" {
            assert_board_state(
                db,
                c.attempt,
                &c.board,
                AttemptState::Starting,
                Phase::Locked,
                None,
            )
            .await;
            assert_eq!(c.log().await, signed_publication);
            assert_eq!(session(db, c.attempt).await.4, "open");
            c.artifacts.set(&published.evk.uri, vec![evk.clone()]);
            restarted.tick().await.unwrap();
        }
        if matches!(fault, "none" | "unavailable EvK") {
            assert_board_state(
                db,
                c.attempt,
                &c.board,
                AttemptState::InProgress,
                Phase::Open,
                None,
            )
            .await;
            let completed = c.log().await;
            assert!(completed.starts_with(&signed_publication));
            let new_actions: Vec<_> = transitions(&completed[signed_publication.len()..])
                .map(|(_, t)| t.action)
                .collect();
            assert_eq!(new_actions, [u8::from(TransitionAction::Unlock)]);
            assert_eq!(session(db, c.attempt).await.4, "completed");
        } else {
            assert_board_state(
                db,
                c.attempt,
                &c.board,
                AttemptState::Failed,
                Phase::Failed,
                Some("dkg_aborted"),
            )
            .await;
            let log = c.log().await;
            assert_eq!(
                transitions(&log).last().unwrap().1.action,
                u8::from(TransitionAction::Abort),
                "{fault}"
            );
            assert!(
                transitions(&log).all(|(_, t)| t.action != u8::from(TransitionAction::Unlock)),
                "{fault}"
            );
            assert_eq!(session(db, c.attempt).await.4, "aborted");
            let secrets_remain: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM core_secret.dkg_snapshot WHERE attempt_id = $1)
                     OR EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL)",
            )
                .bind(Uuid::from(c.attempt))
                .fetch_one(db)
                .await
                .unwrap();
            assert!(!secrets_remain, "{fault}");
        }
    }
}
