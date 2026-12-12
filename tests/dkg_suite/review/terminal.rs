use super::super::*;

/// [KG-12], BA-15. Both direct terminal commits and recovery of a previously signed
/// terminal operation abort a Starting session and clear its round deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn terminal_attempt_clears_an_open_session_deadline(db: PgPool) {
    for interrupted in [false, true] {
        let c = Ceremony::new(&db).await;
        let (_, lifecycle, _) = c.process(Arc::new(ShortDkg));
        lifecycle
            .run(c.attempt, Edge::Start, Actor::Core)
            .await
            .unwrap();
        let (_, _, _, deadline, status) = session(&db, c.attempt).await;
        assert_eq!(deadline, Some(c.start + ROUND_SECS));
        assert_eq!(status, "open");

        if interrupted {
            c.board.cancel().await.unwrap();
            assert_eq!(outcome(&db, c.attempt).await.0, "starting");
            let (_, restarted, _) = c.process(Arc::new(ShortDkg));
            restarted.reconcile_at_startup().await.unwrap();
        } else {
            lifecycle
                .run(c.attempt, Edge::Cancel, Actor::Core)
                .await
                .unwrap();
        }
        assert_board_state(
            &db,
            c.attempt,
            &c.board,
            AttemptState::Cancelled,
            Phase::Cancelled,
            None,
        )
        .await;
        let (_, _, _, deadline, status) = session(&db, c.attempt).await;
        assert_eq!(deadline, None);
        assert_eq!(status, "aborted");
    }
}
