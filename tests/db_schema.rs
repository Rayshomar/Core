//! Schema tests of the Core DB (`db/Design.md` §3 and §4): comments, fixed-length columns,
//! CHECKs, uniques and reversibility. The protocol tables' own constraints are in
//! `tests/db_protocol_schema.rs`; Core's DSK share in `core_secret` is in
//! `tests/db_secret_schema_conformance.rs`.
//!
//! Needs `DATABASE_URL` (a PostgreSQL where the role may `CREATE DATABASE`): `sqlx::test` creates
//! a throw-away database per test and applies `db/migrations/` to it.

mod common;

use common::{
    CHECK, ElectionOpts, UNIQUE, assert_sqlstate, election, organization, try_election,
    try_participant,
};
use sqlx::PgPool;
use sqlx::migrate::Migrator;

static MIGRATOR: Migrator = sqlx::migrate!("db/migrations");

/// Tables built by the migrations (`db/Design.md` §4).
const TABLES: [&str; 27] = [
    "organization",
    "deployer",
    "election",
    "election_attempt",
    "participant",
    "eligibility",
    "registration_token",
    "api_key",
    "chain_tx",
    "contract",
    "attempt_contract",
    "ballot",
    "indexer_cursor",
    "dkg_session",
    "dkg_message",
    "key_material",
    "core_secret.dsk_share",
    "core_secret.dkg_snapshot",
    "tally",
    "partial_decryption",
    "result",
    "tally_attestation",
    "board_entry",
    "db_board_ballot_state",
    "db_board_ballot_checkpoint",
    "state_transition",
    "wasm_artifact",
];

/// Every fixed-length `bytea` column: table, column, required length in bytes.
const FIXED_LENGTH: [(&str, &str, usize); 36] = [
    ("deployer", "address", 20),
    ("election_attempt", "bbsc_address", 20),
    ("election_attempt", "eligibility_root", 32),
    ("election_attempt", "params_hash", 32),
    ("eligibility", "leaf", 32),
    ("registration_token", "token_hash", 32),
    ("api_key", "key_hash", 32),
    ("chain_tx", "from_address", 20),
    ("chain_tx", "to_address", 20),
    ("chain_tx", "tx_hash", 32),
    ("contract", "address", 20),
    ("contract", "deploy_tx", 32),
    ("ballot", "leaf", 32),
    ("db_board_ballot_state", "leaf", 32),
    ("board_entry", "tally_guard", 36),
    ("ballot", "payload_hash", 32),
    ("ballot", "user_op_hash", 32),
    ("ballot", "tx_hash", 32),
    ("indexer_cursor", "contract_address", 20),
    ("indexer_cursor", "last_block_hash", 32),
    ("dkg_session", "session_id", 32),
    ("dkg_session", "transcript_hash", 32),
    ("dkg_message", "payload_hash", 32),
    ("dkg_message", "tx_hash", 32),
    ("key_material", "hash", 32),
    ("tally", "counted_list_hash", 32),
    ("tally", "cipher_tally_hash", 32),
    ("partial_decryption", "share_hash", 32),
    ("partial_decryption", "tx_hash", 32),
    ("result", "result_hash", 32),
    ("tally_attestation", "verifier", 20),
    ("tally_attestation", "attested_hash", 32),
    ("tally_attestation", "tx_hash", 32),
    ("board_entry", "prev_hash", 32),
    ("board_entry", "entry_hash", 32),
    ("wasm_artifact", "sha256", 32),
];

/// `bytea` columns of variable length (credentials and signatures, ballot and call data, cached
/// public keys, backend DKG data, the leaf list).
const VARIABLE_LENGTH: [(&str, &str); 11] = [
    ("election_attempt", "leaf_list"),
    ("participant", "credential"),
    ("participant", "pop"),
    ("participant", "replacement_auth"),
    ("ballot", "payload"),
    ("chain_tx", "calldata"),
    ("dkg_session", "backend_data"),
    ("key_material", "data"),
    ("board_entry", "payload"),
    ("board_entry", "signature"),
    ("board_entry", "submitter_signature"),
];

/// `bytea` columns of schema `core_secret`: `hash` is 32 bytes and `data` is variable.
/// The generic length probe only covers the public schema.
const CORE_SECRET_BYTEA: [(&str, &str); 4] = [
    ("dsk_share", "hash"),
    ("dsk_share", "data"),
    ("dkg_snapshot", "hash"),
    ("dkg_snapshot", "data"),
];

/// db/Design.md §6: schema `core_secret`, and every table and every column of `public` and
/// `core_secret`, carry a `COMMENT ON`. Tables outside `public` are named with their schema.
#[sqlx::test(migrations = "db/migrations")]
async fn every_table_and_column_has_a_comment(pool: PgPool) {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT (CASE WHEN n.nspname = 'public' THEN '' ELSE n.nspname || '.' END || relname)::text
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('public', 'core_secret') AND c.relkind = 'r'
           AND relname <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for table in TABLES {
        assert!(tables.iter().any(|t| t == table), "table {table} missing");
    }
    let schema_comment: Option<String> = sqlx::query_scalar(
        "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace
         WHERE nspname = 'core_secret'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        schema_comment.is_some(),
        "schema core_secret has no comment"
    );
    let uncommented_tables: Vec<String> = sqlx::query_scalar(
        "SELECT (n.nspname || '.' || relname)::text
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('public', 'core_secret') AND c.relkind = 'r'
           AND relname <> '_sqlx_migrations'
           AND obj_description(c.oid, 'pg_class') IS NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(uncommented_tables.is_empty(), "{uncommented_tables:?}");
    let uncommented_columns: Vec<String> = sqlx::query_scalar(
        "SELECT (n.nspname || '.' || c.relname || '.' || a.attname)::text
         FROM pg_attribute a
         JOIN pg_class c ON c.oid = a.attrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('public', 'core_secret') AND c.relkind = 'r'
           AND c.relname <> '_sqlx_migrations'
           AND a.attnum > 0 AND NOT a.attisdropped
           AND col_description(c.oid, a.attnum) IS NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(uncommented_columns.is_empty(), "{uncommented_columns:?}");
}

/// Every `bytea` column is either listed as fixed-length or as variable-length, so a new one
/// cannot slip in without a length decision.
#[sqlx::test(migrations = "db/migrations")]
async fn every_bytea_column_is_classified(pool: PgPool) {
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
         WHERE table_schema IN ('public', 'core_secret') AND udt_name = 'bytea'
           AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for (table, column) in columns {
        let known = FIXED_LENGTH
            .iter()
            .any(|(t, c, _)| (*t, *c) == (table.as_str(), column.as_str()))
            || VARIABLE_LENGTH.contains(&(table.as_str(), column.as_str()))
            || CORE_SECRET_BYTEA.contains(&(table.as_str(), column.as_str()));
        assert!(known, "bytea column {table}.{column} is not classified");
    }
}

/// Every fixed-length `bytea` column accepts its length and rejects one byte less and one more.
///
/// Probes a temporary copy of the table (CHECKs kept, NOT NULL dropped) with a row that sets
/// only that column, so the other columns' constraints do not interfere.
#[sqlx::test(migrations = "db/migrations")]
async fn fixed_length_bytea_columns_reject_other_lengths(pool: PgPool) {
    for (table, column, len) in FIXED_LENGTH {
        for probe in [len - 1, len, len + 1] {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TEMP TABLE probe (LIKE {table} INCLUDING CONSTRAINTS) ON COMMIT DROP"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "DO $$ DECLARE c name; BEGIN
                     FOR c IN SELECT attname FROM pg_attribute
                              WHERE attrelid = 'probe'::regclass AND attnum > 0 AND NOT attisdropped
                     LOOP EXECUTE format('ALTER TABLE probe ALTER COLUMN %I DROP NOT NULL', c);
                     END LOOP;
                 END $$",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO probe ({column}) VALUES ($1)"
            )))
            .bind(vec![0xab_u8; probe])
            .execute(&mut *tx)
            .await;
            if probe == len {
                result.unwrap_or_else(|e| panic!("{table}.{column} rejects {len} bytes: {e}"));
            } else {
                let err = result.expect_err(&format!("{table}.{column} accepts {probe} bytes"));
                let code = err.as_database_error().and_then(|e| e.code());
                assert_eq!(code.as_deref(), Some(CHECK), "{table}.{column}: {err}");
            }
        }
    }
}

/// db/Design.md §4.3: `threshold`, `attestations_required`, `min_counted` and
/// `max_ballots_per_leaf` have lower bounds.
#[sqlx::test(migrations = "db/migrations")]
async fn election_numeric_lower_bounds(pool: PgPool) {
    let org = organization(&pool).await;
    let bad = [
        ElectionOpts {
            threshold: 1,
            ..Default::default()
        },
        ElectionOpts {
            attestations_required: 0,
            ..Default::default()
        },
        ElectionOpts {
            min_counted: 0,
            ..Default::default()
        },
        ElectionOpts {
            max_ballots_per_leaf: 0,
            ..Default::default()
        },
    ];
    for opts in bad {
        assert_sqlstate(try_election(&pool, org, &opts).await, CHECK);
    }
    election(&pool, org).await;
}

/// db/Design.md §4.3: the five durations are positive, `mapping_retention_days` is not negative.
#[sqlx::test(migrations = "db/migrations")]
async fn election_durations_are_positive(pool: PgPool) {
    let org = organization(&pool).await;
    let id = election(&pool, org).await;
    for column in [
        "dkg_round_secs",
        "verification_window_secs",
        "attestation_window_secs",
        "decryption_window_secs",
        "result_window_secs",
    ] {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE election SET {column} = 0 WHERE id = $1"
        )))
        .bind(id)
        .execute(&pool)
        .await;
        assert_sqlstate(result, CHECK);
    }
    let result = sqlx::query("UPDATE election SET mapping_retention_days = -1 WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert_sqlstate(result, CHECK);
}

/// db/Design.md §4.3: `target = 'evm'` needs `chain_id` and `deployer_id`.
#[sqlx::test(migrations = "db/migrations")]
async fn evm_target_needs_chain_and_deployer(pool: PgPool) {
    let org = organization(&pool).await;
    let evm = ElectionOpts {
        target: "evm",
        ..Default::default()
    };
    assert_sqlstate(try_election(&pool, org, &evm).await, CHECK);
    let deployer = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployer (id, organization_id, scope, chain_id, address)
         VALUES ($1, $2, 'organization', 31337, $3)",
    )
    .bind(deployer)
    .bind(org)
    .bind(vec![0x11_u8; 20])
    .execute(&pool)
    .await
    .unwrap();
    let no_chain = ElectionOpts {
        target: "evm",
        deployer_id: Some(deployer),
        ..Default::default()
    };
    assert_sqlstate(try_election(&pool, org, &no_chain).await, CHECK);
    let ok = ElectionOpts {
        target: "evm",
        chain_id: Some(31337),
        deployer_id: Some(deployer),
        ..Default::default()
    };
    try_election(&pool, org, &ok).await.unwrap();
}

/// db/Design.md §4.2: `organization_id` is null exactly for the `operator` scope.
#[sqlx::test(migrations = "db/migrations")]
async fn deployer_organization_is_null_iff_operator(pool: PgPool) {
    let org = organization(&pool).await;
    let insert = |org: Option<uuid::Uuid>, scope: &'static str, byte: u8| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO deployer (id, organization_id, scope, chain_id, address)
                 VALUES ($1, $2, $3::text::deployer_scope, 1, $4)",
            )
            .bind(uuid::Uuid::now_v7())
            .bind(org)
            .bind(scope)
            .bind(vec![byte; 20])
            .execute(&pool)
            .await
        }
    };
    assert_sqlstate(insert(None, "organization", 1).await, CHECK);
    assert_sqlstate(insert(Some(org), "operator", 2).await, CHECK);
    insert(None, "operator", 3).await.unwrap();
    insert(Some(org), "organization", 4).await.unwrap();
    // (chain_id, address) is unique.
    assert_sqlstate(insert(None, "operator", 3).await, UNIQUE);
}

/// db/Design.md §4.5, eligibility §1: the credential is set iff its kind is, 64 bytes for `p256`
/// and 20 for `secp256k1` and `eoa`.
#[sqlx::test(migrations = "db/migrations")]
async fn participant_credential_kind_and_length(pool: PgPool) {
    let election = election(&pool, organization(&pool).await).await;
    type Case<'a> = (&'a str, Option<(&'a str, &'a [u8])>, bool);
    let cases: [Case<'_>; 7] = [
        ("none", None, true),
        ("p256-64", Some(("p256", &[1u8; 64][..])), true),
        ("p256-20", Some(("p256", &[2u8; 20][..])), false),
        ("secp-20", Some(("secp256k1", &[3u8; 20][..])), true),
        ("secp-64", Some(("secp256k1", &[4u8; 64][..])), false),
        ("eoa-20", Some(("eoa", &[5u8; 20][..])), true),
        ("eoa-21", Some(("eoa", &[6u8; 21][..])), false),
    ];
    for (id, credential, ok) in cases {
        let result = try_participant(&pool, election, id, "voter", credential).await;
        if ok {
            result.unwrap_or_else(|e| panic!("{id}: {e}"));
        } else {
            assert_sqlstate(result, CHECK);
        }
    }
    // Kind without credential, and credential without kind.
    let kind_only = sqlx::query(
        "INSERT INTO participant (id, election_id, external_id, role, credential_kind)
         VALUES ($1, $2, 'kind-only-2', 'voter', 'eoa')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(election)
    .execute(&pool)
    .await;
    assert_sqlstate(kind_only, CHECK);
    let credential_only = sqlx::query(
        "INSERT INTO participant (id, election_id, external_id, role, credential)
         VALUES ($1, $2, 'credential-only', 'voter', $3)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(election)
    .bind(vec![7_u8; 20])
    .execute(&pool)
    .await;
    assert_sqlstate(credential_only, CHECK);
}

/// db/Design.md §4.5: `(election_id, credential)` is unique where set.
#[sqlx::test(migrations = "db/migrations")]
async fn credential_is_unique_per_election(pool: PgPool) {
    let org = organization(&pool).await;
    let (a, b) = (election(&pool, org).await, election(&pool, org).await);
    let credential = Some(("eoa", &[9_u8; 20][..]));
    try_participant(&pool, a, "v1", "voter", credential)
        .await
        .unwrap();
    assert_sqlstate(
        try_participant(&pool, a, "v2", "voter", credential).await,
        UNIQUE,
    );
    try_participant(&pool, b, "v1", "voter", credential)
        .await
        .unwrap();
}

/// db/Design.md §4.5: `(election_id, external_id, role)` is unique; the same external ID may be
/// both a voter and an authority.
#[sqlx::test(migrations = "db/migrations")]
async fn external_id_is_unique_per_role(pool: PgPool) {
    let election = election(&pool, organization(&pool).await).await;
    try_participant(&pool, election, "person-1", "voter", None)
        .await
        .unwrap();
    assert_sqlstate(
        try_participant(&pool, election, "person-1", "voter", None).await,
        UNIQUE,
    );
    try_participant(&pool, election, "person-1", "authority", None)
        .await
        .unwrap();
}

/// Weights are not negative (`db/Design.md` §4.5).
#[sqlx::test(migrations = "db/migrations")]
async fn participant_weight_is_not_negative(pool: PgPool) {
    let election = election(&pool, organization(&pool).await).await;
    let id = try_participant(&pool, election, "w", "voter", None)
        .await
        .unwrap();
    let result = sqlx::query("UPDATE participant SET weight = -1 WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert_sqlstate(result, CHECK);
}

/// All migrations revert to version 0 (leaving no table or enum of `public` and no schema
/// `core_secret`) and re-apply.
#[sqlx::test(migrations = false)]
async fn migrations_revert_to_zero_and_reapply(pool: PgPool) {
    async fn objects(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public' AND c.relkind IN ('r', 'v', 'S') AND c.relname <> '_sqlx_migrations'
             UNION ALL
             SELECT t.typname::text FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
             WHERE n.nspname = 'public' AND t.typtype = 'e'
             UNION ALL
             SELECT nspname::text FROM pg_namespace WHERE nspname = 'core_secret'",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }
    MIGRATOR.run(&pool).await.unwrap();
    assert!(!objects(&pool).await.is_empty());
    MIGRATOR.undo(&pool, 0).await.unwrap();
    assert_eq!(objects(&pool).await, Vec::<String>::new());
    MIGRATOR.run(&pool).await.unwrap();
    assert!(!objects(&pool).await.is_empty());
}
