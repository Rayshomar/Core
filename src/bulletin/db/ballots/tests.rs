use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use alloy_primitives::{Address, B256, keccak256};
use protocol::board::{BallotSubmission, Eligibility, PublishedKeys, verify_log_for_board};
use protocol::encoding::{
    BoardEntryKind, CredentialKind, ElectionConfig, Party, ballot_metadata,
    no_chain_ballot_signature_hash,
};
use protocol::ids::AttemptId;
use protocol::merkle::{MerkleTree, Role, leaf};
use serde_json::Value;
use sqlx::PgPool;

use super::*;
use crate::bulletin::{BulletinBoard, DbBoard};
use crate::clock::Clock;
use crate::elections::transitions::{Boards, Lifecycle, NoDkg};
use crate::secrets::dev::DevBackend;
use crate::secrets::{KeyRef, OperatorSigner, SecretBackend};
use crate::workers::scheduler::{NoTally, Scheduler};

const START: i64 = 1_900_000_000;
const END: i64 = START + 60;

async fn stopped_attempt(pool: &PgPool) -> (Uuid, Uuid) {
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

async fn signer(key_byte: &str) -> Arc<dyn OperatorSigner> {
    let key = format!("0x{}", key_byte.repeat(32));
    DevBackend::from_lookup(move |_| Some(key.clone()))
        .signer(&KeyRef::Env("test_key".into()))
        .await
        .unwrap()
}

type MirrorRow = (Value, i64, i64);

async fn mirror_rows(pool: &PgPool, attempt: Uuid) -> Vec<MirrorRow> {
    sqlx::query_as(
        "SELECT to_jsonb(ballot) - ARRAY['created_at', 'updated_at'],
                extract(epoch FROM created_at)::bigint, extract(epoch FROM updated_at)::bigint
         FROM ballot WHERE attempt_id = $1 ORDER BY board_index",
    )
    .bind(attempt)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// [SM-36] The mirror reflects both final statuses and can be replayed from the log. [BS-19]
/// A real board submission keeps the scheduler in Stopped until the board finalizes it.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_mirror_replays_and_drives_the_scheduler(pool: PgPool) {
    let (attempt, election) = stopped_attempt(&pool).await;
    let attempt_id = AttemptId::try_from(attempt).unwrap();
    let operator = signer("10").await;
    let voters = [signer("11").await, signer("12").await];
    let kind = CredentialKind::Secp256k1;
    let leaves = voters
        .each_ref()
        .map(|v| leaf(Role::Voter, kind, v.address().as_slice(), 1));
    let tree = MerkleTree::new(&leaves).unwrap();
    let now = Arc::new(AtomicI64::new(START));
    let clock: Clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let board = DbBoard::with_clock(pool.clone(), operator.clone(), attempt_id, clock.clone());
    board
        .initialize(
            ElectionConfig {
                startTime: START as u64,
                endTime: END as u64,
                revotePolicy: 1,
                maxBallotsPerLeaf: 2,
                coreOperator: operator.address(),
                ..Default::default()
            },
            vec![
                Party {
                    leaf: B256::repeat_byte(7),
                    ..Default::default()
                },
                Party::default(),
            ],
            2,
            Eligibility {
                root: tree.root(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    board.publish_keys(PublishedKeys::default()).await.unwrap();
    board.unlock().await.unwrap();

    let mut sent = Vec::new();
    for (index, (voter, leaf)) in voters.iter().zip(leaves).enumerate() {
        let participant = Uuid::now_v7();
        sqlx::query(
            "WITH voter AS (
                 INSERT INTO participant (id, election_id, external_id, role)
                 VALUES ($1, $2, $1::uuid::text, 'voter') RETURNING id
             )
             INSERT INTO eligibility (attempt_id, participant_id, leaf, leaf_index, proof)
             SELECT $3, id, $4, $5, '{}' FROM voter",
        )
        .bind(participant)
        .bind(election)
        .bind(attempt)
        .bind(leaf.as_slice())
        .bind(index as i32)
        .execute(&pool)
        .await
        .unwrap();
        let payload = vec![index as u8 + 1; 64];
        let hash = keccak256(&payload);
        let digest = no_chain_ballot_signature_hash(
            &ballot_metadata(board.chain_id(), board.address(), leaf),
            hash,
        );
        let receipt = board
            .submit_ballot(BallotSubmission {
                role: Role::Voter,
                kind,
                credential: voter.address().to_vec().into(),
                weight: 1,
                proof: tree.proof(index),
                bytes: payload.clone().into(),
                signature: voter.sign_hash(digest).unwrap().to_vec().into(),
            })
            .await
            .unwrap();
        assert_eq!(receipt.entry_hash, receipt.head_hash);
        sent.push((participant, payload, hash));
    }
    board.stop().await.unwrap();

    let boards: Boards = {
        let board = board.clone();
        Arc::new(move |id| {
            assert_eq!(id, attempt_id);
            Arc::new(board.clone())
        })
    };
    let lifecycle = Lifecycle::new(
        pool.clone(),
        boards,
        Arc::new(NoDkg),
        operator.address(),
        B256::ZERO,
    );
    let scheduler = Scheduler::new(pool.clone(), lifecycle, clock, Arc::new(NoTally));
    now.store(END + 1, Ordering::SeqCst);
    assert_eq!(
        scheduler.tick().await.unwrap(),
        0,
        "board ballots are pending"
    );
    board
        .post_verification(BallotVerification {
            indices: vec![0, 1],
            statuses: vec![BallotStatus::Verified.into(), BallotStatus::Rejected.into()],
            witnesses: vec![0, 7],
        })
        .await
        .unwrap();
    assert_eq!(
        scheduler.tick().await.unwrap(),
        1,
        "final ballots allow Finishing"
    );

    let mirrored = mirror_rows(&pool, attempt).await;
    assert_eq!(mirrored.len(), 2);
    for (index, (row, created_at, updated_at)) in mirrored.iter().enumerate() {
        let (participant, payload, hash) = &sent[index];
        let id = row["id"].as_str().unwrap().parse::<Uuid>().unwrap();
        assert_eq!(id.get_version_num(), 7);
        let (status, reason) = if index == 0 {
            ("verified", None)
        } else {
            ("rejected", Some("7"))
        };
        assert_eq!(
            *row,
            json!({
                "id": id,
                "attempt_id": attempt, "leaf": pg_bytes(leaves[index].as_slice()),
                "participant_id": participant, "board_index": index, "payload_hash": pg_bytes(hash.as_slice()),
                "payload": pg_bytes(payload), "payload_ref": {"strategy": 1, "hash": hash, "size": payload.len(), "uri": ""},
                "source": "external", "status": status, "reject_reason": reason, "skip_witness_index": null,
                "user_op_hash": null, "tx_hash": null, "block_number": null, "log_index": null,
                "verification_tx_id": null,
            })
        );
        assert_eq!((*created_at, *updated_at), (START, END + 1));
    }

    let log = board.log(0).await.unwrap();
    verify_log_for_board(&log, operator.address(), board.address()).unwrap();
    assert!(verify_log_for_board(&log, operator.address(), Address::ZERO).is_err());
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM ballot WHERE attempt_id = $1")
        .bind(attempt)
        .execute(&mut *tx)
        .await
        .unwrap();
    for entry in &log {
        match BoardEntryKind::try_from(entry.kind).unwrap() {
            BoardEntryKind::Ballot => mirror_ballot(&mut tx, attempt, entry).await.unwrap(),
            BoardEntryKind::BallotVerification => {
                mirror_verification(&mut tx, attempt, entry).await.unwrap()
            }
            _ => {}
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(mirror_rows(&pool, attempt).await, mirrored);
}

fn pg_bytes(bytes: &[u8]) -> String {
    format!("\\x{}", alloy_primitives::hex::encode(bytes))
}
