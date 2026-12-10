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
