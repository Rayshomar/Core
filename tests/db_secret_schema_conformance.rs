//! Conformance tests, pending #34: Core's DSK share lives only in the `core_secret` schema, which
//! backup jobs exclude, and nothing outside that schema depends on it (BA-07, ADR-0066 point 4,
//! `db/Design.md` §4.10).
//!
//! Layout pinned here: `public.key_material` holds public objects only (`key_kind` = `ek`, `evk`,
//! `crs`, `vk`); the share is a row of `core_secret.dsk_share` (`attempt_id` unique, referencing
//! `public.election_attempt` without cascade; `hash` 32 bytes; `data` NULL exactly when
//! `destroyed_at` is set).
//!
//! Needs `DATABASE_URL` (a PostgreSQL where the role may `CREATE DATABASE`): `sqlx::test` creates
//! a throw-away database per test and applies `db/migrations/` to it.

use sqlx::PgPool;
use uuid::Uuid;

/// SQLSTATE `invalid_text_representation` (an enum label that does not exist).
const INVALID_TEXT: &str = "22P02";
/// SQLSTATE `foreign_key_violation`.
const FOREIGN_KEY: &str = "23503";
/// SQLSTATE `unique_violation`.
const UNIQUE: &str = "23505";
/// SQLSTATE `check_violation`.
const CHECK: &str = "23514";

/// Asserts that `result` failed with the database error `code`.
fn assert_sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>, code: &str) {
    let err = result.expect_err("statement must fail");
    let db = err
        .as_database_error()
        .unwrap_or_else(|| panic!("not a database error: {err}"));
    assert_eq!(db.code().as_deref(), Some(code), "{db}");
}

async fn assert_secret_schema_exists(pool: &PgPool) {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'core_secret')",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(exists, "schema core_secret is missing");
}

/// Inserts an organization, an election (no-chain target) and its attempt 1 in `ready`, with every
/// NOT NULL column of `db/Design.md` §4.1, §4.3 and §4.4, and returns the attempt's ID.
async fn attempt(pool: &PgPool) -> Uuid {
    let (org, election, attempt) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO organization (id, external_id, created_at, updated_at)
         VALUES ($1, $2, now(), now())",
    )
    .bind(org)
    .bind(format!("org-{org}"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO election (
             id, organization_id, external_id, name, ballot_type, ballot_params,
             start_at, end_at, threshold, revote_policy, storage_strategy, verifier_set,
             attestations_required, min_counted, max_ballots_per_leaf, dkg_round_secs,
             verification_window_secs, attestation_window_secs, decryption_window_secs,
             result_window_secs, registration_mode, report_invalid, mapping_retention_days,
             target, created_at, updated_at)
         VALUES (
             $1, $2, $3, 'Test election', 'single_choice/v1', '{\"candidates\": 2}',
             now() + interval '1 day', now() + interval '2 days', 2, 'single', 'calldata',
             '[\"0x1111111111111111111111111111111111111111\",
               \"0x2222222222222222222222222222222222222222\"]',
             2, 1, 1, 3600, 3600, 3600, 3600, 3600, 'interface_or_token', false, 0,
             'none', now(), now())",
    )
    .bind(election)
    .bind(org)
    .bind(format!("election-{election}"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO election_attempt (
             id, election_id, attempt_no, state, chain_permissioned, registrations_reset,
             state_changed_at, created_at, updated_at)
         VALUES ($1, $2, 1, 'ready', false, false, now(), now(), now())",
    )
    .bind(attempt)
    .bind(election)
    .execute(pool)
    .await
    .unwrap();
    attempt
}

/// Inserts a share row for `attempt`: party 3, a `hash` of `hash_len` bytes, the given `data`, and
/// `destroyed_at` set if `destroyed`.
async fn insert_share(
    pool: &PgPool,
    attempt: Uuid,
    hash_len: usize,
    data: Option<&[u8]>,
    destroyed: bool,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO core_secret.dsk_share
             (attempt_id, party_index, hash, data, kek_id, destroyed_at, created_at)
         VALUES ($1, 3, $2, $3, 'kek-1', CASE WHEN $4 THEN now() END, now())",
    )
    .bind(attempt)
    .bind(vec![0xab_u8; hash_len])
    .bind(data)
    .bind(destroyed)
    .execute(pool)
    .await
}

/// [SM-07] Schema `core_secret` exists and holds `dsk_share` with exactly the pinned columns,
/// types and nullability, and `attempt_id` references `public.election_attempt` without a
/// cascading or nulling delete action.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn core_secret_holds_dsk_share_with_the_pinned_columns(pool: PgPool) {
    assert_secret_schema_exists(&pool).await;
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT column_name::text, udt_name::text, is_nullable::text
         FROM information_schema.columns
         WHERE table_schema = 'core_secret' AND table_name = 'dsk_share'
         ORDER BY column_name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let expected = [
        ("attempt_id", "uuid", "NO"),
        ("created_at", "timestamptz", "NO"),
        ("data", "bytea", "YES"),
        ("destroyed_at", "timestamptz", "YES"),
        ("hash", "bytea", "NO"),
        ("kek_id", "text", "NO"),
        ("party_index", "int2", "NO"),
    ]
    .map(|(c, t, n)| (c.to_owned(), t.to_owned(), n.to_owned()));
    assert_eq!(columns, expected);

    // confdeltype: a = no action, r = restrict, c = cascade, n = set null, d = set default.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT confdeltype::text FROM pg_constraint
         WHERE contype = 'f'
           AND conrelid = 'core_secret.dsk_share'::regclass
           AND confrelid = 'public.election_attempt'::regclass",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(actions.len(), 1, "one foreign key to election_attempt");
    assert!(
        ["a", "r"].contains(&actions[0].as_str()),
        "delete action {}",
        actions[0]
    );
}

/// [SM-07] `public.key_material` cannot hold the share: `key_kind`'s labels are exactly `ek`,
/// `evk`, `crs`, `vk`, and inserting kind `core_dsk_share` fails.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn key_material_has_no_share_kind(pool: PgPool) {
    let labels: Vec<String> = sqlx::query_scalar(
        "SELECT e.enumlabel::text FROM pg_enum e
         JOIN pg_type t ON t.oid = e.enumtypid
         JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'public' AND t.typname = 'key_kind'
         ORDER BY e.enumsortorder",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(labels, ["ek", "evk", "crs", "vk"]);

    let attempt = attempt(&pool).await;
    let insert = sqlx::query(
        "INSERT INTO public.key_material (id, attempt_id, kind, hash, created_at)
         VALUES ($1, $2, 'core_dsk_share', $3, now())",
    )
    .bind(Uuid::now_v7())
    .bind(attempt)
    .bind(vec![0xab_u8; 32])
    .execute(&pool)
    .await;
    assert_sqlstate(insert, INVALID_TEXT);
}

/// [SM-07] No object outside `core_secret` depends on the schema or an object in it (no foreign
/// key, column type, view, rule, trigger, default or function), so a dump taken with
/// `--exclude-schema=core_secret` restores. The internal triggers PostgreSQL adds to
/// `election_attempt` for `dsk_share`'s own foreign key belong to that constraint, so they count
/// as inside the schema.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn nothing_outside_core_secret_depends_on_it(pool: PgPool) {
    assert_secret_schema_exists(&pool).await;
    // The schema each side of a pg_depend row belongs to; an unknown catalog gives NULL, which
    // counts as outside, so a new kind of dependency fails the test rather than passing silently.
    // A table's TOAST relation lives in `pg_toast` and is dumped with the table.
    let outside: Vec<String> = sqlx::query_scalar(
        "WITH secret AS (SELECT oid FROM pg_namespace WHERE nspname = 'core_secret'),
         dep AS (
           SELECT d.classid, d.objid, d.objsubid, d.refclassid, d.refobjid,
             CASE d.classid
               WHEN 'pg_class'::regclass THEN
                 (SELECT relnamespace FROM pg_class WHERE oid = d.objid)
               WHEN 'pg_type'::regclass THEN
                 (SELECT typnamespace FROM pg_type WHERE oid = d.objid)
               WHEN 'pg_proc'::regclass THEN
                 (SELECT pronamespace FROM pg_proc WHERE oid = d.objid)
               WHEN 'pg_constraint'::regclass THEN
                 (SELECT connamespace FROM pg_constraint WHERE oid = d.objid)
               WHEN 'pg_rewrite'::regclass THEN
                 (SELECT c.relnamespace FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class
                  WHERE r.oid = d.objid)
               WHEN 'pg_trigger'::regclass THEN
                 (SELECT CASE WHEN t.tgisinternal AND t.tgconstraint <> 0
                           THEN (SELECT connamespace FROM pg_constraint
                                 WHERE oid = t.tgconstraint)
                           ELSE c.relnamespace END
                  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                  WHERE t.oid = d.objid)
               WHEN 'pg_attrdef'::regclass THEN
                 (SELECT c.relnamespace FROM pg_attrdef a JOIN pg_class c ON c.oid = a.adrelid
                  WHERE a.oid = d.objid)
               WHEN 'pg_policy'::regclass THEN
                 (SELECT c.relnamespace FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
                  WHERE p.oid = d.objid)
             END AS dep_ns,
             CASE d.refclassid
               WHEN 'pg_namespace'::regclass THEN d.refobjid
               WHEN 'pg_class'::regclass THEN
                 (SELECT relnamespace FROM pg_class WHERE oid = d.refobjid)
               WHEN 'pg_type'::regclass THEN
                 (SELECT typnamespace FROM pg_type WHERE oid = d.refobjid)
               WHEN 'pg_proc'::regclass THEN
                 (SELECT pronamespace FROM pg_proc WHERE oid = d.refobjid)
               WHEN 'pg_constraint'::regclass THEN
                 (SELECT connamespace FROM pg_constraint WHERE oid = d.refobjid)
             END AS ref_ns
           FROM pg_depend d
         )
         SELECT pg_describe_object(classid, objid, objsubid)
                || ' -> ' || pg_describe_object(refclassid, refobjid, 0)
         FROM dep
         WHERE ref_ns = (SELECT oid FROM secret)
           AND dep_ns IS DISTINCT FROM (SELECT oid FROM secret)
           AND dep_ns IS DISTINCT FROM 'pg_toast'::regnamespace
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(outside.is_empty(), "depend on core_secret: {outside:?}");

    // Function bodies other than SQL-standard ones are not tracked in pg_depend.
    let functions: Vec<String> = sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname NOT IN ('core_secret', 'pg_catalog', 'information_schema')
           AND p.prosrc ILIKE '%core_secret%'
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(functions.is_empty(), "name core_secret: {functions:?}");
}

/// [SM-02] [SM-07] A second share row for the same attempt fails: Core-API holds at most one share
/// per attempt.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn second_share_for_an_attempt_fails(pool: PgPool) {
    let attempt = attempt(&pool).await;
    insert_share(&pool, attempt, 32, Some(b"sealed"), false)
        .await
        .unwrap();
    assert_sqlstate(
        insert_share(&pool, attempt, 32, Some(b"sealed-2"), false).await,
        UNIQUE,
    );
}

/// [SM-07] The share's `hash` is exactly 32 bytes: 31 and 33 bytes fail, 32 is accepted.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn share_hash_is_32_bytes(pool: PgPool) {
    let attempt = attempt(&pool).await;
    for len in [31, 33] {
        assert_sqlstate(
            insert_share(&pool, attempt, len, Some(b"sealed"), false).await,
            CHECK,
        );
    }
    insert_share(&pool, attempt, 32, Some(b"sealed"), false)
        .await
        .unwrap();
}

/// [SM-07] `data` is NULL exactly when `destroyed_at` is set: a live row without data and a
/// destroyed row with data fail; a destroyed row (`data` NULL, `destroyed_at` set) is accepted.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn share_data_is_null_exactly_when_destroyed(pool: PgPool) {
    let attempt = attempt(&pool).await;
    assert_sqlstate(insert_share(&pool, attempt, 32, None, false).await, CHECK);
    assert_sqlstate(
        insert_share(&pool, attempt, 32, Some(b"sealed"), true).await,
        CHECK,
    );
    insert_share(&pool, attempt, 32, None, true).await.unwrap();
}

/// [SM-07] Deleting an attempt that still has a share row fails: the share is never removed by a
/// silent cascade.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #34"]
async fn deleting_an_attempt_with_a_share_fails(pool: PgPool) {
    let attempt = attempt(&pool).await;
    insert_share(&pool, attempt, 32, Some(b"sealed"), false)
        .await
        .unwrap();
    let delete = sqlx::query("DELETE FROM public.election_attempt WHERE id = $1")
        .bind(attempt)
        .execute(&pool)
        .await;
    assert_sqlstate(delete, FOREIGN_KEY);
}
