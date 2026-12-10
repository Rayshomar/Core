use super::super::*;
use dkg::{ArtifactFetcher, Finalized, PublicOutputs};
use protocol::sealed_secret::{KdfParams, Kind, SealedSecret};
use std::sync::atomic::AtomicBool;

#[derive(Default)]
struct PendingFinalization(AtomicBool);

impl Backend for PendingFinalization {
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
        if !self.0.load(Ordering::SeqCst) {
            return Err(dkg::Error::Artifact);
        }
        Ok(Finalized {
            sealed_dsk: SealedSecret::seal(
                Kind::DecryptionShare,
                KdfParams::default(),
                passphrase,
                b"fixture share",
            )?,
            transcript_hash: B256::repeat_byte(1),
            public: PublicOutputs {
                ek: Arc::from([]),
                evk: Arc::from([]),
                crs: Arc::from([]),
                verification_keys: vec![Vec::new(); state.params().parties.len()],
                backend_data: Vec::new(),
            },
        })
    }
}

/// [KG-13], BA-15. An irreconcilable signed final transcript aborts the board and removes
/// the snapshot and any remaining share.
#[sqlx::test(migrations = "db/migrations")]
async fn mismatched_final_transcript_aborts_and_removes_secrets(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let backend = Arc::new(PendingFinalization::default());
    let (_, _, tick) = c.process(backend.clone());
    tick.tick().await.unwrap();
    let params = c.params().await;
    for who in [Who::P256, Who::K1] {
        let (_, approval) = c.approval(&params, &*backend, who);
        c.post(&params, who, &approval).await;
    }
    tick.tick().await.unwrap();
    let closed = c.log().await;
    assert_eq!(
        transitions(&closed).last().unwrap().1.action,
        u8::from(TransitionAction::CloseDkgRound)
    );
    let mut keys = fixtures::keys();
    keys.transcriptHash = B256::repeat_byte(2);
    append_publication_fixture(&c, &keys, closed.last().unwrap()).await;
    backend.0.store(true, Ordering::SeqCst);
    tick.tick().await.unwrap();
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Failed,
        Phase::Failed,
        Some("dkg_aborted"),
    )
    .await;
    let log = c.log().await;
    assert!(transitions(&log).any(|(_, t)| t.action == u8::from(TransitionAction::Abort)));
    assert!(transitions(&log).all(|(_, t)| t.action != u8::from(TransitionAction::Unlock)));
    assert_eq!(session(&db, c.attempt).await.4, "aborted");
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

pub(super) async fn append_publication_fixture(
    c: &Ceremony,
    keys: &PublishedKeys,
    prev: &BoardEntry,
) {
    let payload = Transition {
        action: TransitionAction::PublishKeys.into(),
        reason: String::new(),
        data: keys.abi_encode().into(),
    }
    .abi_encode();
    let seq = prev.seq + 1;
    let hash = board_entry_hash(
        seq,
        prev.entry_hash,
        BoardEntryKind::Transition.into(),
        &payload,
        c.start as u64,
    );
    let signature = c.cast.f.operator.sign_eip191(hash).unwrap();
    sqlx::query(
        "INSERT INTO board_entry (attempt_id, seq, prev_hash, kind, payload, created_at, entry_hash, signature)
         VALUES ($1, $2, $3, 'transition', $4, to_timestamp($5), $6, $7)",
    )
    .bind(Uuid::from(c.attempt))
    .bind(seq as i64)
    .bind(prev.entry_hash.as_slice())
    .bind(payload)
    .bind(c.start)
    .bind(hash.as_slice())
    .bind(signature.as_slice())
    .execute(&c.db)
    .await
    .unwrap();
}
