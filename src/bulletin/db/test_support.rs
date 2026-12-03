use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

use crate::secrets::{DevBackend, KeyRef, OperatorSigner, SecretBackend};

pub(super) const START: i64 = 1_900_000_000;
pub(super) const END: i64 = START + 60;

pub(super) async fn stopped_attempt(pool: &PgPool) -> (Uuid, Uuid) {
    let org = Uuid::now_v7();
    let election = Uuid::now_v7();
    let attempt = Uuid::now_v7();
    sqlx::query(
        "WITH org AS (
             INSERT INTO organization (id, external_id) VALUES ($1, 'org') RETURNING id
         ), election AS (
             INSERT INTO election (id, organization_id, external_id, name, ballot_type,
                 ballot_params, start_at, end_at, threshold, revote_policy, storage_strategy,
                 verifier_set, attestations_required, min_counted, max_ballots_per_leaf,
                 dkg_round_secs, verification_window_secs, attestation_window_secs,
                 decryption_window_secs, result_window_secs, report_invalid, mapping_retention_days,
                 target)
             SELECT $2, id, 'election', 'Test election', 'single_choice/v1', '{}',
                 to_timestamp($4), to_timestamp($5), 2, 'single', 'calldata', '[]', 2, 1, 2,
                 60, 60, 60, 60, 60, false, 0, 'none' FROM org RETURNING id
         )
         INSERT INTO election_attempt (id, election_id, attempt_no, state)
         SELECT $3, id, 1, 'stopped' FROM election",
    )
    .bind(org)
    .bind(election)
    .bind(attempt)
    .bind(START)
    .bind(END)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE election SET current_attempt_id = $2 WHERE id = $1")
        .bind(election)
        .bind(attempt)
        .execute(pool)
        .await
        .unwrap();
    (attempt, election)
}

pub(super) async fn signer(key_byte: &str) -> Arc<dyn OperatorSigner> {
    let key = format!("0x{}", key_byte.repeat(32));
    DevBackend::from_lookup(move |_| Some(key.clone()))
        .signer(&KeyRef::Env("test_key".into()))
        .await
        .unwrap()
}
