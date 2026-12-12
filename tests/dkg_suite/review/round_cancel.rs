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
            (1..party).collect()
        } else {
            ShortDkg.recipients(round, party, params)
        }
    }
    fn advance(&self, state: &State, inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, dkg::Error> {
        if state.current_round() == Some(0)
            && usize::from(state.party()) == state.params().parties.len()
        {
            return Ok((1..state.party())
                .map(|recipient| Outgoing::Private {
                    recipient,
                    payload: Zeroizing::new(format!("dealer slot {recipient}").into_bytes()),
                })
                .collect());
        }
        ShortDkg.advance(state, inbox)
    }
}

/// #155. [KG-10] [KG-12], T4. A dealer batch with many frozen parties retains signed
/// append order and does not reuse a prior slot's head or admit the same slot twice.
#[sqlx::test(migrations = "db/migrations")]
async fn dealer_batch_posts_each_core_slot_in_order(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let election = election_of(&db, c.attempt.into()).await;
    let mut extra = Vec::new();
    for index in 0..12u16 {
        let signer =
            crate::board_suite::k1_signer(format!("0x{:064x}", u64::from(index) + 100)).await;
        common::try_participant(
            &db,
            election,
            &format!("extra-{index}"),
            "authority",
            Some(("secp256k1", signer.address().as_slice())),
        )
        .await
        .unwrap();
        extra.push(signer);
    }
    let (_, _, tick) = c.process(Arc::new(BatchRound));
    tick.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &BatchRound, who);
        c.post(&params, who, &approval).await;
    }
    for signer in extra {
        let party = params
            .parties
            .iter()
            .position(|p| p.credential.as_ref() == signer.address().as_slice())
            .unwrap()
            + 1;
        let (_, approval) = dkg_init(&params, &BatchRound, party as u16, &|digest| {
            signer.sign_hash(digest).unwrap().to_vec()
        })
        .unwrap();
        let entry = c.entry(&params, &approval, false);
        let signature = signer.sign_hash(keccak256(entry.abi_encode())).unwrap();
        c.board
            .post_dkg_message(
                entry,
                Submitter::Party {
                    signature: signature.to_vec().into(),
                },
            )
            .await
            .unwrap();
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
    assert_eq!(core.len(), params.parties.len() - 1);
    for (index, (entry, message)) in core.iter().enumerate() {
        assert_eq!(usize::from(message.to), index + 1);
        if index > 0 {
            assert_eq!(entry.seq, core[index - 1].0.seq + 1);
            assert_eq!(entry.prev_hash, core[index - 1].0.entry_hash);
        }
    }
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
