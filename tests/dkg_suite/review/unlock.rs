use super::super::*;
use super::finalization::append_publication_fixture;

/// [KG-13] [DF-06] [SM-06] Generic unlock cannot bypass the managed board's share gate.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #40"]
async fn managed_publication_without_share_refuses_generic_unlock(db: PgPool) {
    let c = Ceremony::new(&db).await;
    custody::initialize(&c).await;
    let log = c.log().await;
    append_publication_fixture(&c, &fixtures::keys(), log.last().unwrap()).await;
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
    assert_eq!(c.log().await, published);
}
