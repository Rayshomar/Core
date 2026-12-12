use super::super::*;
use super::admission::use_off_chain_storage;

#[derive(Debug, Default)]
struct SlowApprovals {
    authorities: Store,
    core: Store,
}

impl Artifacts for SlowApprovals {
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>> {
        if self
            .authorities
            .chunks
            .lock()
            .unwrap()
            .contains_key(&reference.uri)
        {
            let chunks = self.authorities.fetch(reference);
            // Either authority's fetch fits in 10 seconds. Fetching both serially takes 12.
            stream::once(async move {
                tokio::time::sleep(Duration::from_secs(6)).await;
                chunks
            })
            .flatten()
            .boxed()
        } else {
            self.core.fetch(reference)
        }
    }

    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>> {
        self.core.upload(bytes)
    }
}

/// [KG-12] [DF-06] Two correctly signed off-chain approvals whose fetch times
/// together exceed the round work budget can still close the round.
#[sqlx::test(migrations = "db/migrations")]
async fn two_slow_authority_artifacts_can_close_the_round(db: PgPool) {
    let c = Ceremony::new(&db).await;
    use_off_chain_storage(&c).await;
    let signer = c.cast.f.operator.clone();
    let store = Arc::new(SlowApprovals::default());
    let coordinator = Arc::new(Coordinator::new(
        db.clone(),
        signer.clone(),
        c.clock.clone(),
        c.custody(),
        Arc::new(ShortDkg),
        store.clone(),
    ));
    let lifecycle =
        Lifecycle::no_chain_with_dkg(db.clone(), signer, B256::ZERO, c.clock.clone(), coordinator);
    lifecycle
        .run(c.attempt, Edge::Start, Actor::Core)
        .await
        .unwrap();
    let params = c.params().await;
    for who in [Who::K1, Who::P256] {
        let (_, approval) = c.approval(&params, &ShortDkg, who);
        let mut entry = c.entry(&params, &approval, true);
        entry.data.uri = artifact_uri(entry.data.hash);
        store
            .authorities
            .set(&entry.data.uri, vec![approval.board_payload().into()]);
        c.board
            .post_dkg_message(entry.clone(), c.cast.f.by(who, &entry))
            .await
            .unwrap();
    }

    let scheduler = Scheduler::new(db.clone(), lifecycle, c.clock.clone(), Arc::new(NoTally));
    tokio::time::timeout(Duration::from_secs(20), scheduler.tick())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session(&db, c.attempt).await.2, 1);
    assert!(
        transitions(&c.log().await)
            .any(|(_, t)| t.action == u8::from(TransitionAction::CloseDkgRound))
    );
}
