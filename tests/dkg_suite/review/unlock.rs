use super::super::*;

/// [KG-13] [DF-06] [SM-06] Generic unlock cannot bypass the managed board's share gate.
#[sqlx::test(migrations = "db/migrations")]
async fn managed_publication_without_share_refuses_generic_unlock(db: PgPool) {
    let c = Ceremony::new(&db).await;
    custody::initialize(&c).await;
    let log = c.log().await;
    let keys = fixtures::keys();
    assert!(c.board.publish_keys(keys.clone()).await.is_err());
    assert_eq!(c.log().await, log);
    append_publication_fixture(&c, &keys, log.last().unwrap()).await;
    assert_eq!(c.board.phase().await.unwrap(), Phase::Locked);
    let published = c.log().await;
    let share_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1 AND data IS NOT NULL)",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(!share_exists);

    assert!(c.board.unlock().await.is_err());
    let lifecycle = Lifecycle::no_chain_with_clock(
        db.clone(),
        c.cast.f.operator.clone(),
        B256::ZERO,
        c.clock.clone(),
    );
    lifecycle.reconcile(c.attempt).await.unwrap();
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Starting,
        Phase::Locked,
        None,
    )
    .await;
    let reconciled = c.log().await;
    assert_eq!(reconciled, published);
    assert!(transitions(&reconciled).all(|(_, t)| t.action != u8::from(TransitionAction::Unlock)));
}
