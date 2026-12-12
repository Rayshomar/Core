use super::super::*;

/// [DF-23], T4. A fresh worker validates the signed EvK without reading ballot payloads
/// appended after Unlock.
#[sqlx::test(migrations = "db/migrations")]
async fn cold_evk_load_stops_at_the_signed_unlock(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let eligibility = rules::Election::new(&c.cast, rules::Rules::default());
    let config = ElectionConfig {
        startTime: c.start as u64,
        endTime: (c.start + ROUND_SECS) as u64,
        tfheParams: TfheParams::V1.id().into(),
        ..eligibility.config.clone()
    };
    c.board
        .initialize(
            config,
            eligibility.parties.clone(),
            eligibility.t,
            eligibility.eligibility.clone(),
        )
        .await
        .unwrap();
    let bytes = tokio::task::spawn_blocking(|| {
        let client = tfhe::ClientKey::generate(TfheParams::V1.config());
        protocol::fhe::safe_serialize(&tfhe::ServerKey::new(&client)).unwrap()
    })
    .await
    .unwrap();
    let mut keys = fixtures::keys();
    keys.evk = reference(&bytes, true);
    c.artifacts.set(URI, vec![bytes.into()]);
    c.board.publish_keys(keys).await.unwrap();
    let unlock = c.board.unlock().await.unwrap();
    for (index, signer) in c.cast.voters.iter().enumerate() {
        let voter = rules::Actor::Voter(index);
        let leaf = c.cast.leaf(voter);
        let mut ballot = rules::draft(&c.cast, voter, eligibility.proof(leaf), b"ballot history");
        let metadata = ballot_metadata(c.board.chain_id(), c.board.address(), leaf);
        let digest = no_chain_ballot_signature_hash(&metadata, keccak256(&ballot.bytes));
        ballot.signature = signer.sign_hash(digest).unwrap().to_vec().into();
        c.board.submit_ballot(ballot).await.unwrap();
    }
    let log = c.log().await;
    assert!(log.last().unwrap().seq > unlock.seq);
    // Keep the signed history intact and fail if a query requests its post-unlock payloads.
    sqlx::raw_sql(
        "ALTER TABLE board_entry RENAME TO fixture_signed_log;
         CREATE FUNCTION fixture_read_payload(entry_kind text, bytes bytea) RETURNS bytea
         LANGUAGE plpgsql AS $$
         BEGIN
           IF entry_kind = 'ballot' THEN RAISE EXCEPTION 'read past Unlock'; END IF;
           RETURN bytes;
         END;
         $$;
         CREATE VIEW board_entry AS
           SELECT attempt_id, seq, kind, prev_hash, entry_hash, signature, submitter_signature,
                  created_at, fixture_read_payload(kind, payload) AS payload
           FROM fixture_signed_log;",
    )
    .execute(&db)
    .await
    .unwrap();
    assert!(c.board.log(0).await.is_err());
    let (worker, _, scheduler) = c.process(Arc::new(ShortDkg));
    let key = worker.evaluation_key(c.attempt).await.unwrap();
    // #155. [DF-23], T4. Model an interrupted post-commit callback: the signed board and DB
    // are terminal before this worker observes them, with its old strong EvK slot still live.
    let weak = Arc::downgrade(&key);
    drop(key);
    sqlx::raw_sql(
        "DROP VIEW board_entry;
         DROP FUNCTION fixture_read_payload(text, bytea);
         ALTER TABLE fixture_signed_log RENAME TO board_entry;",
    )
    .execute(&db)
    .await
    .unwrap();
    c.board.cancel().await.unwrap();
    sqlx::query("UPDATE election_attempt SET state = 'cancelled' WHERE id = $1")
        .bind(Uuid::from(c.attempt))
        .execute(&db)
        .await
        .unwrap();
    // The normal scheduler does not reconcile an already terminal attempt. It must still
    // retire the worker's cached key when the post-commit callback was missed.
    scheduler.tick().await.unwrap();
    assert!(
        weak.upgrade().is_none(),
        "normal scheduler tick retained a terminal EvK"
    );
    assert!(worker.evaluation_key(c.attempt).await.is_err());
}
