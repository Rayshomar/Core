//! Schema tests of the protocol tables of the Core DB (`db/Design.md` §4.9-§4.11, §4.15-§4.17,
//! §4.19): the uniques and primary keys that allow one value per slot, and the append-only
//! `board_entry` (ADR-0067 point 4). Comments and byte lengths of these tables are checked with
//! the others in `tests/db_schema.rs`.
//!
//! Needs `DATABASE_URL` (a PostgreSQL where the role may `CREATE DATABASE`): `sqlx::test` creates
//! a throw-away database per test and applies `db/migrations/` to it.

mod common;

use common::{CHECK, UNIQUE, assert_sqlstate, attempt};
use sqlx::PgPool;
use uuid::Uuid;

/// SQLSTATE `restrict_violation`, raised by the `board_entry` trigger.
const RESTRICT: &str = "23001";

async fn dkg_session(pool: &PgPool, attempt: Uuid) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dkg_session (id, attempt_id, session_id, backend, round, status)
         VALUES ($1, $2, $3, 'test', 1, 'open')",
    )
    .bind(id)
    .bind(attempt)
    .bind(vec![1_u8; 32])
    .execute(pool)
    .await?;
    Ok(id)
}

async fn dkg_message(
    pool: &PgPool,
    session: Uuid,
    round: i32,
    from: i16,
    to: Option<i16>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO dkg_message
             (id, session_id, round, from_party, to_party, payload_hash, payload_ref)
         VALUES ($1, $2, $3, $4, $5, $6, 'null'::jsonb)",
    )
    .bind(Uuid::now_v7())
    .bind(session)
    .bind(round)
    .bind(from)
    .bind(to)
    .bind(vec![2_u8; 32])
    .execute(pool)
    .await
    .map(|_| ())
}

async fn partial(pool: &PgPool, attempt: Uuid, party: i16) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO partial_decryption
             (id, attempt_id, party_index, share_hash, share_ref, status)
         VALUES ($1, $2, $3, $4, 'null'::jsonb, 'posted')",
    )
    .bind(Uuid::now_v7())
    .bind(attempt)
    .bind(party)
    .bind(vec![3_u8; 32])
    .execute(pool)
    .await
    .map(|_| ())
}

async fn attestation(pool: &PgPool, attempt: Uuid, subject: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO tally_attestation
             (attempt_id, verifier, subject, attested_hash, tx_hash, block_number)
         VALUES ($1, $2, $3::text::attestation_subject, $4, $5, 1)",
    )
    .bind(attempt)
    .bind(vec![4_u8; 20])
    .bind(subject)
    .bind(vec![5_u8; 32])
    .bind(vec![6_u8; 32])
    .execute(pool)
    .await
    .map(|_| ())
}

async fn wasm_artifact(pool: &PgPool, file: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO wasm_artifact
             (id, module, version, file, sha256, size, manifest_version, published_at)
         VALUES ($1, 'signing', '1.0.0', $2, $3, 1, '1', now())",
    )
    .bind(Uuid::now_v7())
    .bind(file)
    .bind(vec![7_u8; 32])
    .execute(pool)
    .await
    .map(|_| ())
}

async fn key_material(
    pool: &PgPool,
    attempt: Uuid,
    kind: &str,
    party: Option<i16>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO key_material (id, attempt_id, kind, party_index, hash)
         VALUES ($1, $2, $3::text::key_kind, $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(attempt)
    .bind(kind)
    .bind(party)
    .bind(vec![8_u8; 32])
    .execute(pool)
    .await
    .map(|_| ())
}

/// db/Design.md §4.10: `party_index` is set exactly for `vk`; one EK, EvK and CRS per attempt and
/// one VK per party.
#[sqlx::test(migrations = "db/migrations")]
async fn key_material_is_unique_per_kind_and_party(pool: PgPool) {
    let attempt = attempt(&pool).await;
    assert_sqlstate(key_material(&pool, attempt, "vk", None).await, CHECK);
    assert_sqlstate(key_material(&pool, attempt, "ek", Some(1)).await, CHECK);

    for kind in ["ek", "evk", "crs"] {
        key_material(&pool, attempt, kind, None).await.unwrap();
        assert_sqlstate(key_material(&pool, attempt, kind, None).await, UNIQUE);
    }
    key_material(&pool, attempt, "vk", Some(1)).await.unwrap();
    key_material(&pool, attempt, "vk", Some(2)).await.unwrap();
    assert_sqlstate(key_material(&pool, attempt, "vk", Some(1)).await, UNIQUE);
}

/// db/Design.md §4.9: one DKG session per attempt.
#[sqlx::test(migrations = "db/migrations")]
async fn dkg_session_is_unique_per_attempt(pool: PgPool) {
    let attempt = attempt(&pool).await;
    dkg_session(&pool, attempt).await.unwrap();
    assert_sqlstate(dkg_session(&pool, attempt).await, UNIQUE);
}

/// db/Design.md §4.9: `(session_id, round, from_party, to_party)` is unique and a NULL
/// `to_party` (broadcast) counts as equal to another NULL.
#[sqlx::test(migrations = "db/migrations")]
async fn dkg_message_broadcast_is_unique_per_sender_and_round(pool: PgPool) {
    let attempt = attempt(&pool).await;
    let session = dkg_session(&pool, attempt).await.unwrap();

    dkg_message(&pool, session, 1, 1, None).await.unwrap();
    assert_sqlstate(dkg_message(&pool, session, 1, 1, None).await, UNIQUE);

    // Another sender, another round, and a directed message of the same sender and round are fine.
    dkg_message(&pool, session, 1, 2, None).await.unwrap();
    dkg_message(&pool, session, 2, 1, None).await.unwrap();
    dkg_message(&pool, session, 1, 1, Some(2)).await.unwrap();
    assert_sqlstate(dkg_message(&pool, session, 1, 1, Some(2)).await, UNIQUE);
}

/// db/Design.md §4.11: one partial per party and attempt.
#[sqlx::test(migrations = "db/migrations")]
async fn partial_decryption_is_unique_per_party(pool: PgPool) {
    let attempt = attempt(&pool).await;
    partial(&pool, attempt, 1).await.unwrap();
    assert_sqlstate(partial(&pool, attempt, 1).await, UNIQUE);
    partial(&pool, attempt, 2).await.unwrap();
}

/// db/Design.md §4.19: one attestation per `(attempt, verifier, subject)`.
#[sqlx::test(migrations = "db/migrations")]
async fn tally_attestation_is_unique_per_verifier_and_subject(pool: PgPool) {
    let attempt = attempt(&pool).await;
    attestation(&pool, attempt, "tally").await.unwrap();
    assert_sqlstate(attestation(&pool, attempt, "tally").await, UNIQUE);
    attestation(&pool, attempt, "result").await.unwrap();
}

/// db/Design.md §4.15: `(module, version, file)` is unique.
#[sqlx::test(migrations = "db/migrations")]
async fn wasm_artifact_is_unique_per_module_version_file(pool: PgPool) {
    wasm_artifact(&pool, "signing.wasm").await.unwrap();
    assert_sqlstate(wasm_artifact(&pool, "signing.wasm").await, UNIQUE);
    wasm_artifact(&pool, "signing.js").await.unwrap();
}

/// db/Design.md §4.17: `state_transition` is a plain table with a generated `bigserial` id.
#[sqlx::test(migrations = "db/migrations")]
async fn state_transition_ids_are_generated(pool: PgPool) {
    let attempt = attempt(&pool).await;
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO state_transition (attempt_id, from_state, to_state, actor)
             VALUES ($1, 'ready', 'starting', 'core')",
        )
        .bind(attempt)
        .execute(&pool)
        .await
        .unwrap();
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM state_transition ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids.len(), 2);
    assert!(ids[0] < ids[1]);
}

/// ADR-0067 point 4: `board_entry` accepts INSERT; UPDATE, DELETE and TRUNCATE are rejected by
/// the trigger, even for the table's owner.
#[sqlx::test(migrations = "db/migrations")]
async fn board_entry_is_append_only(pool: PgPool) {
    let attempt = attempt(&pool).await;
    sqlx::query(
        "INSERT INTO board_entry
             (attempt_id, seq, prev_hash, kind, payload, created_at, entry_hash, signature)
         VALUES ($1, 0, $2, 'ballot', $3, now(), $4, $3)",
    )
    .bind(attempt)
    .bind(vec![0_u8; 32])
    .bind(vec![0_u8; 1])
    .bind(vec![8_u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    assert_sqlstate(
        sqlx::query("UPDATE board_entry SET kind = 'other'")
            .execute(&pool)
            .await,
        RESTRICT,
    );
    assert_sqlstate(
        sqlx::query("DELETE FROM board_entry").execute(&pool).await,
        RESTRICT,
    );
    assert_sqlstate(
        sqlx::query("TRUNCATE board_entry").execute(&pool).await,
        RESTRICT,
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM board_entry")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}
