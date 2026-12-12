use super::super::*;
use dkg::BackendAdvance;

#[derive(Debug)]
struct PublishingRound;

impl Backend for PublishingRound {
    fn backend_id(&self) -> &str {
        ShortDkg.backend_id()
    }

    fn rounds(&self) -> u16 {
        ShortDkg.rounds()
    }

    fn recipients(&self, round: u16, party: u16, params: &Params) -> Vec<u16> {
        ShortDkg.recipients(round, party, params)
    }

    fn advance_with_snapshot(
        &self,
        state: &State,
        inbox: &[Received<'_>],
        publish: &dyn Fn(&[u8]) -> Result<String, dkg::Error>,
    ) -> Result<BackendAdvance, dkg::Error> {
        if state.current_round() == Some(0) && state.party() == 3 {
            publish(b"dealer object waiting for upload")?;
        }
        Ok(BackendAdvance {
            outgoing: ShortDkg.advance(state, inbox)?,
            snapshot: Zeroizing::new(state.backend_snapshot().to_vec()),
        })
    }
}

#[derive(Debug)]
struct BatchRound;

impl Backend for BatchRound {
    fn backend_id(&self) -> &str {
        ShortDkg.backend_id()
    }
    fn rounds(&self) -> u16 {
        ShortDkg.rounds()
    }
    fn recipients(&self, round: u16, party: u16, params: &Params) -> Vec<u16> {
        if round == 1 && usize::from(party) == params.parties.len() {
            vec![1, 2]
        } else {
            ShortDkg.recipients(round, party, params)
        }
    }
    fn advance(&self, state: &State, inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, dkg::Error> {
        if state.current_round() == Some(0) && state.party() == 3 {
            return Ok(vec![
                Outgoing::Private {
                    recipient: 1,
                    payload: Zeroizing::new(b"first dealer slot".to_vec()),
                },
                Outgoing::Private {
                    recipient: 2,
                    payload: Zeroizing::new(b"second dealer slot".to_vec()),
                },
            ]);
        }
        ShortDkg.advance(state, inbox)
    }
}

/// #155. [KG-10] [KG-12], T4. A dealer batch retains signed append order and
/// does not reuse a prior slot's head or admit the same slot twice.
#[sqlx::test(migrations = "db/migrations")]
async fn dealer_batch_posts_each_core_slot_in_order(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let (_, _, tick) = c.process(Arc::new(BatchRound));
    tick.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &BatchRound, who);
        c.post(&params, who, &approval).await;
    }
    tick.tick().await.unwrap();
    let log = c.log().await;
    let core: Vec<_> = log
        .iter()
        .filter(|entry| entry.kind == u8::from(BoardEntryKind::DkgMessage))
        .filter_map(|entry| {
            DkgMessage::abi_decode(&entry.payload)
                .ok()
                .map(|message| (entry, message))
        })
        .filter(|(_, message)| message.round == 1 && message.leaf.is_zero())
        .collect();
    assert_eq!(core.len(), 2);
    assert_eq!((core[0].1.to, core[1].1.to), (1, 2));
    assert_eq!(core[1].0.seq, core[0].0.seq + 1);
    assert_eq!(core[1].0.prev_hash, core[0].0.entry_hash);
}

/// #155. [KG-12] [DF-06] [SM-08], BA-15. A dealer upload cannot hold the attempt lock
/// across a timely cancellation, and its late completion cannot close or unlock the round.
#[sqlx::test(migrations = "db/migrations")]
async fn cancellation_during_dealer_upload_prevents_round_progress(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let (_, lifecycle, tick) = c.process(Arc::new(PublishingRound));
    tick.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &PublishingRound, who);
        c.post(&params, who, &approval).await;
    }
    let (entered, release) = c.artifacts.hold_upload();
    let mut pending = tokio::spawn(async move { tick.tick().await });
    tokio::select! {
        reached = tokio::time::timeout(Duration::from_secs(10), entered.notified()) => {
            reached.expect("the dealer upload was not reached");
        }
        done = &mut pending => panic!("the round ended before the upload: {done:?}"),
    }
    tokio::time::timeout(
        Duration::from_secs(3),
        lifecycle.run(c.attempt, Edge::Cancel, Actor::Core),
    )
    .await
    .expect("cancellation waited for the dealer upload")
    .unwrap();
    release.notify_waiters();
    pending.await.unwrap().unwrap();
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Cancelled,
        Phase::Cancelled,
        None,
    )
    .await;
    assert_eq!(session(&db, c.attempt).await.4, "aborted");
    assert!(transitions(&c.log().await).all(|(_, transition)| {
        transition.action != u8::from(TransitionAction::CloseDkgRound)
            && transition.action != u8::from(TransitionAction::Unlock)
    }));
    let secrets_remain: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM core_secret.dkg_snapshot WHERE attempt_id = $1)
             OR EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL)",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(!secrets_remain);
}
