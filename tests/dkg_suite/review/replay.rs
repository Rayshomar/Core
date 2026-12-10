use super::super::*;
use super::finalization::append_publication_fixture;

/// [DF-05] [DF-06] [KG-13], P2. A restart can rebuild inline artifacts from the signed
/// transcript with a durable share. A conflicting publication prevents unlock.
#[sqlx::test(migrations = "db/migrations")]
async fn inline_key_mirrors_replay_across_unlock(db: PgPool) {
    use dkg::insecure_dev::InsecureDev;

    for mismatch in [false, true] {
        let c = Ceremony::new(&db).await;
        let (_, _, tick) = c.process(Arc::new(InsecureDev));
        tick.tick().await.unwrap();
        let params = c.params().await;
        for who in [Who::P256, Who::K1] {
            let (_, approval) = c.approval(&params, &InsecureDev, who);
            c.post(&params, who, &approval).await;
        }

        // Interrupt only completion, after the share has already replaced the snapshot.
        sqlx::query(
            "ALTER TABLE dkg_session ADD CONSTRAINT fixture_no_unlock
             CHECK (status <> 'completed') NOT VALID",
        )
        .execute(&db)
        .await
        .unwrap();
        tick.tick().await.unwrap();
        assert_eq!(c.board.phase().await.unwrap(), Phase::Locked);
        let (durable, snapshot): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL),
                    EXISTS (SELECT 1 FROM core_secret.dkg_snapshot WHERE attempt_id = $1)",
        )
        .bind(Uuid::from(c.attempt)).fetch_one(&db).await.unwrap();
        assert!(durable);
        assert!(!snapshot);
        let log = c.log().await;
        let publication = transitions(&log).last().unwrap().1;
        assert_eq!(publication.action, u8::from(TransitionAction::PublishKeys));
        let keys = PublishedKeys::abi_decode_validate(&publication.data).unwrap();
        if mismatch {
            let mut conflicting = keys.clone();
            conflicting.ek.hash = B256::repeat_byte(0x71);
            replace_publication_fixture(&c, &conflicting, &log[log.len() - 2]).await;
        }
        delete_inline_key_mirrors(&c).await;
        sqlx::query("ALTER TABLE dkg_session DROP CONSTRAINT fixture_no_unlock")
            .execute(&db)
            .await
            .unwrap();
        drop(tick);

        let (_, restarted, _) = c.process(Arc::new(InsecureDev));
        restarted.reconcile(c.attempt).await.unwrap();
        if mismatch {
            assert_ne!(c.board.phase().await.unwrap(), Phase::Open);
            assert!(
                transitions(&c.log().await)
                    .all(|(_, t)| t.action != u8::from(TransitionAction::Unlock))
            );
            continue;
        }
        assert_board_state(
            &db,
            c.attempt,
            &c.board,
            AttemptState::InProgress,
            Phase::Open,
            None,
        )
        .await;
        assert_inline_key_mirrors(&c, &keys).await;

        delete_inline_key_mirrors(&c).await;
        let (worker, _, _) = c.process(Arc::new(InsecureDev));
        worker.evaluation_key(c.attempt).await.unwrap();
        assert_inline_key_mirrors(&c, &keys).await;
    }
}

async fn replace_publication_fixture(c: &Ceremony, keys: &PublishedKeys, prev: &BoardEntry) {
    // Both publications are operator-signed. Replace the head in this isolated fixture
    // to model each possible published commitment against the same ceremony.
    sqlx::query("ALTER TABLE board_entry DISABLE TRIGGER board_entry_no_update_delete")
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM board_entry WHERE attempt_id = $1 AND seq = $2")
        .bind(Uuid::from(c.attempt))
        .bind((prev.seq + 1) as i64)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE board_entry ENABLE TRIGGER board_entry_no_update_delete")
        .execute(&c.db)
        .await
        .unwrap();
    append_publication_fixture(c, keys, prev).await;
}

async fn delete_inline_key_mirrors(c: &Ceremony) {
    sqlx::query("DELETE FROM key_material WHERE attempt_id = $1 AND kind IN ('ek', 'crs', 'vk')")
        .bind(Uuid::from(c.attempt))
        .execute(&c.db)
        .await
        .unwrap();
}

async fn assert_inline_key_mirrors(c: &Ceremony, keys: &PublishedKeys) {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT data FROM key_material WHERE attempt_id = $1 AND kind IN ('ek', 'crs', 'vk')
         ORDER BY kind, party_index",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_all(&c.db)
    .await
    .unwrap();
    for (reference, bytes) in [&keys.ek, &keys.crs]
        .into_iter()
        .chain(&keys.vks)
        .zip(&rows)
    {
        assert!(reference.matches(bytes));
    }
    assert_eq!(rows.len(), 2 + keys.vks.len());
}
