use super::super::*;

/// [KG-10] [DF-05], T4. Oversized managed DKG input leaves the signed head unchanged.
#[sqlx::test(migrations = "db/migrations")]
async fn oversized_round_zero_admission_preserves_the_signed_head(db: PgPool) {
    for (fault, off_chain) in [("inline", false), ("off-chain", true), ("signature", false)] {
        let c = Ceremony::new(&db).await;
        if off_chain {
            use_off_chain_storage(&c).await;
        }
        let (_, _, tick) = c.process(Arc::new(ShortDkg));
        tick.tick().await.unwrap();
        let params = c.params().await;
        let (_, mut message) = c.approval(&params, &ShortDkg, Who::K1);
        if fault == "inline" {
            message.payload.push(0);
            assert_eq!(
                message.payload.len(),
                ::dkg::MAX_ROUND_ZERO_PAYLOAD_BYTES + 1
            );
            message.signature = c.sign(Who::K1, message.signing_hash(&params));
        }
        let mut entry = c.entry(&params, &message, off_chain);
        if fault == "off-chain" {
            entry.data.size = ::dkg::MAX_ROUND_ZERO_BOARD_BYTES as u64 + 1;
        }
        let submitter = if fault == "signature" {
            Submitter::Party {
                signature: vec![0; ::dkg::MAX_DKG_SIGNATURE_BYTES + 1].into(),
            }
        } else {
            c.cast.f.by(Who::K1, &entry)
        };
        let before = c.log().await.pop().unwrap().entry_hash;
        assert!(
            c.board.post_dkg_message(entry, submitter).await.is_err(),
            "{fault}"
        );
        assert_eq!(c.log().await.pop().unwrap().entry_hash, before, "{fault}");
    }
}

pub(super) async fn use_off_chain_storage(c: &Ceremony) {
    sqlx::query("UPDATE election SET storage_strategy = 'offchain' WHERE current_attempt_id = $1")
        .bind(Uuid::from(c.attempt))
        .execute(&c.db)
        .await
        .unwrap();
}

/// [KG-10] [KG-12], T4. The open development dealer round admits the Core slots only.
#[cfg(feature = "insecure-dev")]
#[sqlx::test(migrations = "db/migrations")]
async fn dealer_round_refuses_authority_routes(db: PgPool) {
    use ::dkg::insecure_dev::InsecureDev;
    use protocol::board::DkgRound;

    let c = Ceremony::new(&db).await;
    let (_, lifecycle, _) = c.process(Arc::new(InsecureDev));
    lifecycle
        .run(c.attempt, Edge::Start, Actor::Core)
        .await
        .unwrap();
    for (action, round) in [
        (TransitionAction::CloseDkgRound, 0),
        (TransitionAction::OpenDkgRound, 1),
    ] {
        let data = DkgRound {
            sessionId: c.session_id(),
            round,
        }
        .abi_encode()
        .into();
        append_transition_fixture(&c, action, data, c.log().await.last().unwrap()).await;
    }

    let params = c.params().await;
    let (_, approval) = c.approval(&params, &InsecureDev, Who::K1);
    for to in [BROADCAST, 1] {
        let mut message = Message {
            round: 1,
            to,
            payload: vec![42],
            ..approval.clone()
        };
        message.signature = c.sign(Who::K1, message.signing_hash(&params));
        let entry = c.entry(&params, &message, false);
        let before = c.log().await.pop().unwrap().entry_hash;
        assert!(
            c.board
                .post_dkg_message(entry.clone(), c.cast.f.by(Who::K1, &entry))
                .await
                .is_err(),
            "authority route to {to}"
        );
        assert_eq!(c.log().await.pop().unwrap().entry_hash, before);

        message.from = params.parties.len().try_into().unwrap();
        message.signature = c
            .cast
            .f
            .operator
            .sign_hash(message.signing_hash(&params))
            .unwrap()
            .to_vec();
        let core = c.entry(&params, &message, false);
        let receipt = c
            .board
            .post_dkg_message(core, Submitter::Operator)
            .await
            .unwrap();
        assert_eq!(c.log().await.pop().unwrap().entry_hash, receipt.head_hash);
        assert_ne!(receipt.head_hash, before);
    }
}
