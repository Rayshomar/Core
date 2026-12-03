use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use alloy_primitives::{Bytes, keccak256};
use alloy_sol_types::SolValue;
use protocol::board::{
    BallotStatus, BallotSubmission, BallotVerification, Configuration, Eligibility, PublishedKeys,
};
use protocol::encoding::{
    BoardEntryKind, CredentialKind, Deadlines, ElectionConfig, VerifierPolicy, ballot_metadata,
    no_chain_ballot_signature_hash, session_id,
};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf};
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::bulletin::db::test_support::{END, START, signer, stopped_attempt};
use crate::bulletin::{BoardError, BulletinBoard, DbBoard, Submitter};

fn inline_blob(bytes: &[u8]) -> BlobRef {
    BlobRef {
        strategy: 1,
        hash: keccak256(bytes),
        size: bytes.len() as u64,
        uri: String::new(),
    }
}

fn pg_bytes(bytes: &[u8]) -> String {
    format!("\\x{}", alloy_primitives::hex::encode(bytes))
}

/// Includes all columns and reads times as seconds to compare them with the signed entries.
async fn mirrors(pool: &PgPool, attempt: Uuid) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
           'tally', (SELECT to_jsonb(t) || jsonb_build_object('computed_at', extract(epoch FROM computed_at)::bigint)
                     FROM tally t WHERE attempt_id = $1),
           'attestations', (SELECT jsonb_agg(to_jsonb(a) || jsonb_build_object(
                               'created_at', extract(epoch FROM created_at)::bigint) ORDER BY block_number)
                            FROM tally_attestation a WHERE attempt_id = $1),
           'partials', (SELECT jsonb_agg(to_jsonb(p) || jsonb_build_object(
                           'created_at', extract(epoch FROM created_at)::bigint,
                           'updated_at', extract(epoch FROM updated_at)::bigint) ORDER BY party_index)
                        FROM partial_decryption p WHERE attempt_id = $1))",
    )
    .bind(attempt)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// [TD-04] [TD-05] [TD-11] [TD-13] [SM-34] The gate uses the log and the q-th attestation's
/// timestamp. Mirrors preserve every post and finding and can be rebuilt from the log.
#[sqlx::test(migrations = "db/migrations")]
async fn tally_mirrors_replay_from_the_signed_log(pool: PgPool) {
    let (attempt, _) = stopped_attempt(&pool).await;
    let operator = signer("10").await;
    let voter = signer("11").await;
    let authority = signer("12").await;
    let verifiers = [signer("13").await, signer("14").await, signer("15").await];
    let kind = CredentialKind::Secp256k1;
    let voter_leaf = leaf(Role::Voter, kind, voter.address().as_slice(), 1);
    let authority_leaf = leaf(Role::Authority, kind, authority.address().as_slice(), 1);
    let now = Arc::new(AtomicI64::new(START));
    let board = DbBoard::with_clock(
        pool.clone(),
        operator.clone(),
        AttemptId::try_from(attempt).unwrap(),
        {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        },
    );
    let advance = |at| now.store(at, Ordering::SeqCst);
    board
        .initialize(
            ElectionConfig {
                coreOperator: operator.address(),
                startTime: START as u64,
                endTime: END as u64,
                revotePolicy: 1,
                storageStrategy: 1,
                maxBallotsPerLeaf: 1,
                verifierPolicy: VerifierPolicy {
                    verifiers: verifiers.iter().map(|v| v.address()).collect(),
                    q: 2,
                    minCounted: 1,
                },
                deadlines: Deadlines {
                    attestationWindowSecs: 60,
                    decryptionWindowSecs: 60,
                    ..Default::default()
                },
                ..Default::default()
            },
            vec![
                Party {
                    leaf: authority_leaf,
                    kind: kind.into(),
                    credential: authority.address().to_vec().into(),
                },
                Party::default(),
            ],
            2,
            Eligibility {
                root: voter_leaf,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    board.publish_keys(PublishedKeys::default()).await.unwrap();
    board.unlock().await.unwrap();

    let ballot = Bytes::from_static(b"ciphertext");
    let metadata = ballot_metadata(board.chain_id(), board.address(), voter_leaf);
    let signature = voter
        .sign_hash(no_chain_ballot_signature_hash(
            &metadata,
            keccak256(&ballot),
        ))
        .unwrap();
    board
        .submit_ballot(BallotSubmission {
            role: Role::Voter,
            kind,
            credential: voter.address().to_vec().into(),
            weight: 1,
            proof: vec![],
            bytes: ballot,
            signature: signature.to_vec().into(),
        })
        .await
        .unwrap();
    board
        .post_verification(BallotVerification {
            indices: vec![0],
            statuses: vec![BallotStatus::Verified.into()],
            witnesses: vec![0],
        })
        .await
        .unwrap();
    advance(END);
    board.close().await.unwrap();

    let posted_at = END + 5;
    advance(posted_at);
    let counted_indices = vec![0u64];
    let counted_list = inline_blob(&counted_indices.abi_encode());
    let cipher_tally = inline_blob(b"cipher tally");
    board
        .post_tally(CipherTally {
            countedCount: 1,
            countedListHash: counted_list.hash,
            countedList: counted_list.clone(),
            cipherTally: cipher_tally.clone(),
            countedIndices: counted_indices,
            cipherTallyBytes: Bytes::from_static(b"cipher tally"),
        })
        .await
        .unwrap();

    assert_eq!(
        mirrors(&pool, attempt).await["tally"],
        json!({
            "attempt_id": attempt, "counted_list_hash": pg_bytes(counted_list.hash.as_slice()),
            "counted_count": 1, "cipher_tally_hash": pg_bytes(cipher_tally.hash.as_slice()),
            "cipher_tally_ref": {"strategy": 1, "hash": cipher_tally.hash, "size": cipher_tally.size, "uri": ""},
            "computed_at": posted_at, "posted_tx_id": null,
        })
    );

    // The board uses its log even if the DB mirror is out of date.
    sqlx::query("UPDATE tally SET counted_count = 0 WHERE attempt_id = $1")
        .bind(attempt)
        .execute(&pool)
        .await
        .unwrap();
    let session = session_id(board.chain_id(), board.address());
    let mut attestation_rows = Vec::new();
    for (verifier, at) in verifiers
        .iter()
        .zip([posted_at + 1, posted_at + 2, posted_at + 3])
    {
        advance(at);
        let attestation = Attestation {
            sessionId: session,
            subject: AttestationSubject::Tally.into(),
            verifier: verifier.address(),
            attestedHash: cipher_tally.hash,
        };
        let signature = verifier
            .sign_hash(keccak256(attestation.abi_encode()))
            .unwrap();
        let receipt = board
            .attest(attestation, signature.to_vec().into())
            .await
            .unwrap();
        attestation_rows.push(json!({
            "attempt_id": attempt, "verifier": pg_bytes(verifier.address().as_slice()),
            "subject": "tally", "attested_hash": pg_bytes(cipher_tally.hash.as_slice()),
            "tx_hash": pg_bytes(receipt.entry_hash.as_slice()), "block_number": receipt.seq,
            "created_at": at,
        }));
    }
    let deadline = posted_at + 2 + 60;
    let partial = |leaf, bytes: &'static [u8]| PartialDecryption {
        sessionId: session,
        leaf,
        data: inline_blob(bytes),
        payload: Bytes::from_static(bytes),
    };
    let core = partial(B256::ZERO, b"core share and proof");
    let theirs = partial(authority_leaf, b"authority share and proof");
    let authority_submitter = || Submitter::Party {
        signature: authority
            .sign_hash(keccak256(theirs.abi_encode()))
            .unwrap()
            .to_vec()
            .into(),
    };
    advance(deadline);
    board
        .post_partial(core.clone(), Submitter::Operator)
        .await
        .unwrap();
    assert_eq!(
        mirrors(&pool, attempt).await["partials"][0]["status"],
        "posted"
    );

    board
        .post_partial(theirs.clone(), authority_submitter())
        .await
        .unwrap();

    // The third attestation does not extend the deadline, and findings remain informational.
    advance(deadline + 1);
    assert!(matches!(
        board
            .post_partial(theirs.clone(), authority_submitter())
            .await,
        Err(BoardError::DeadlinePassed)
    ));
    advance(deadline + 2);
    board
        .post_partial_verification(B256::ZERO, false)
        .await
        .unwrap();
    board
        .post_partial_verification(authority_leaf, true)
        .await
        .unwrap();

    sqlx::query("UPDATE tally SET counted_count = 1 WHERE attempt_id = $1")
        .bind(attempt)
        .execute(&pool)
        .await
        .unwrap();
    let mirrored = mirrors(&pool, attempt).await;
    assert_eq!(mirrored["attestations"], json!(attestation_rows));
    assert_eq!(mirrored["partials"].as_array().unwrap().len(), 2);
    for (i, (share, status)) in [(&theirs.data, "valid"), (&core.data, "invalid")]
        .into_iter()
        .enumerate()
    {
        let row = &mirrored["partials"][i];
        let id = row["id"].as_str().unwrap().parse::<Uuid>().unwrap();
        assert_eq!(id.get_version_num(), 7);
        assert_eq!(
            *row,
            json!({
                "id": id, "attempt_id": attempt, "party_index": i + 1,
                "share_hash": pg_bytes(share.hash.as_slice()),
                "share_ref": {"strategy": 1, "hash": share.hash, "size": share.size, "uri": ""},
                "status": status, "tx_hash": null, "created_at": deadline, "updated_at": deadline + 2,
            })
        );
    }

    let log = board.log(0).await.unwrap();
    protocol::board::verify_log_for_board(&log, operator.address(), board.address()).unwrap();
    let config = Configuration::abi_decode(&log[0].payload).unwrap();
    let mut tx = pool.begin().await.unwrap();
    for statement in [
        "DELETE FROM partial_decryption WHERE attempt_id = $1",
        "DELETE FROM tally_attestation WHERE attempt_id = $1",
        "DELETE FROM tally WHERE attempt_id = $1",
    ] {
        sqlx::query(statement)
            .bind(attempt)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    for entry in &log {
        match BoardEntryKind::try_from(entry.kind).unwrap() {
            BoardEntryKind::CipherTally => mirror_tally(&mut tx, attempt, entry).await.unwrap(),
            BoardEntryKind::TallyAttestation => {
                mirror_attestation(&mut tx, attempt, entry).await.unwrap()
            }
            BoardEntryKind::PartialDecryption => {
                mirror_partial(&mut tx, attempt, entry, &config.parties)
                    .await
                    .unwrap()
            }
            BoardEntryKind::Transition => {
                mirror_partial_verification(&mut tx, attempt, entry, &config.parties)
                    .await
                    .unwrap()
            }
            _ => {}
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(mirrors(&pool, attempt).await, mirrored);
}
