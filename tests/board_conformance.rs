//! Conformance tests: the `BulletinBoard` interface and the no-chain board's
//! hash-chained, signed log (`src/Design.md` §7, data formats §6, ADR-0067 point 1, BA-10), with
//! the Proposed rules of `rayshomar_core::bulletin` and `protocol::board`.
//!
//! Two groups:
//! - generic tests (`generic_*`, in `tests/board_suite/`) are written against `impl BulletinBoard`
//!   through a factory, so `EvmBoard` (#51) can run them on its board too: the phase guards and the
//!   event stream;
//! - `DbBoard` tests read the `board_entry` rows and the served log: the hash chain, the operator
//!   and submitter signatures, receipts, `verify_log`, the party checks and the test-election mark.
//!
//! Keys come from Foundry, never from the code under test: Anvil's key 0 is the operator, and the
//! parties use the keys of `test-vectors/signatures.json`. Needs `DATABASE_URL` (a role that may
//! `CREATE DATABASE`): `sqlx::test` creates a database per test and applies `db/migrations/`.

mod board_suite;
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use board_suite::{
    Fixture, Op, Who, call, eligibility, generic_events_resume, generic_phase_guards_forward,
    generic_phase_guards_terminal, initialize, keys, message, ops_except,
};
use protocol::board::{BROADCAST, BoardEntry, Configuration, DkgMessage, LogError, verify_log};
use protocol::encoding::{BoardEntryKind, CredentialKind, Party, board_entry_hash, session_id};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf};
use protocol::signature::{eth_signed_message_hash, recover};
use rayshomar_core::bulletin::{BoardError, BulletinBoard, DbBoard, Receipt, Submitter};
use rayshomar_core::clock::Clock;
use sqlx::PgPool;
use uuid::Uuid;

fn assert_eip191_by(hash: B256, sig: &[u8], signer: Address) {
    assert_eq!(recover(eth_signed_message_hash(hash), sig), Some(signer));
}

/// The harness itself: each test key signs a DKG message in the encoding its credential kind
/// requires ([DF-21]), and the authorities' leaves differ from each other and from Core's.
#[tokio::test]
async fn harness_signs_as_each_credential_kind() {
    let f = Fixture::new().await;
    let m = DkgMessage {
        leaf: f.p256_party().leaf,
        ..Default::default()
    };
    for who in [
        Who::P256,
        Who::P256Other,
        Who::K1,
        Who::K1Other,
        Who::Operator,
    ] {
        f.sign(who, &m);
    }
    let leaves = [
        f.p256_party().leaf,
        f.k1_party().leaf,
        f.voter_leaf(),
        B256::ZERO,
    ];
    for (i, a) in leaves.iter().enumerate() {
        assert!(leaves[i + 1..].iter().all(|b| a != b), "leaf {i} repeats");
    }
}

// ---- the no-chain board's rows ----

/// The board of a fresh no-chain attempt in `ready`, and the attempt's ID. The factory of the
/// generic tests; #38 and #51 swap it for theirs.
async fn db_board(pool: &PgPool, f: &Fixture) -> (DbBoard, Uuid) {
    let attempt = common::attempt(pool).await;
    let board = DbBoard::new(
        pool.clone(),
        f.operator.clone(),
        AttemptId::try_from(attempt).unwrap(),
    );
    (board, attempt)
}

/// One `board_entry` row, with `created_at` as Unix seconds and whether it has no fraction.
#[derive(Debug, sqlx::FromRow)]
struct Row {
    seq: i64,
    prev_hash: Vec<u8>,
    kind: String,
    payload: Vec<u8>,
    whole_seconds: bool,
    unix_seconds: i64,
    entry_hash: Vec<u8>,
    signature: Vec<u8>,
    submitter_signature: Option<Vec<u8>>,
}

async fn rows(pool: &PgPool, attempt: Uuid) -> Vec<Row> {
    sqlx::query_as(
        "SELECT seq, prev_hash, kind, payload,
                extract(epoch FROM created_at) = floor(extract(epoch FROM created_at))
                    AS whole_seconds,
                floor(extract(epoch FROM created_at))::bigint AS unix_seconds,
                entry_hash, signature, submitter_signature
         FROM board_entry WHERE attempt_id = $1 ORDER BY seq",
    )
    .bind(attempt)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The code of a stored `kind`: the snake_case name of its `BoardEntryKind` (Proposed).
fn kind_code(name: &str) -> u8 {
    let kind = match name {
        "configuration" => BoardEntryKind::Configuration,
        "ballot" => BoardEntryKind::Ballot,
        "ballot_verification" => BoardEntryKind::BallotVerification,
        "dkg_message" => BoardEntryKind::DkgMessage,
        "cipher_tally" => BoardEntryKind::CipherTally,
        "tally_attestation" => BoardEntryKind::TallyAttestation,
        "partial_decryption" => BoardEntryKind::PartialDecryption,
        "result" => BoardEntryKind::Result,
        "transition" => BoardEntryKind::Transition,
        other => panic!("unknown board entry kind {other:?}"),
    };
    kind.into()
}

/// A log of every entry kind of this slice: the configuration, Core's DKG message, one of each
/// authority, the keys and the unlock.
async fn full_log(board: &DbBoard, f: &Fixture) -> Vec<Receipt> {
    let mut receipts = vec![initialize(board, f).await];
    let own = message(board, 0, B256::ZERO, BROADCAST);
    receipts.push(
        board
            .post_dkg_message(own, Submitter::Operator)
            .await
            .unwrap(),
    );
    for (who, party) in [(Who::P256, f.p256_party()), (Who::K1, f.k1_party())] {
        let m = message(board, 0, party.leaf, BROADCAST);
        receipts.push(
            board
                .post_dkg_message(m.clone(), f.by(who, &m))
                .await
                .unwrap(),
        );
    }
    receipts.push(board.publish_keys(keys()).await.unwrap());
    receipts.push(board.unlock().await.unwrap());
    receipts
}

async fn head(board: &DbBoard) -> Vec<BoardEntry> {
    board.log(0).await.unwrap()
}

/// Asserts that `result` is the refusal `expected` and that the board's log did not change.
async fn assert_refused_on_db(
    board: &DbBoard,
    result: Result<Receipt, BoardError>,
    expected: fn(&BoardError) -> bool,
    before: &[BoardEntry],
    case: &str,
) {
    match result {
        Err(e) => assert!(expected(&e), "{case}: refused with {e:?}"),
        Ok(r) => panic!("{case}: appended as {r:?}"),
    }
    assert_eq!(head(board).await, before, "{case}: the log changed");
}

// ---- hash chain, signatures, receipts (DbBoard) ----

/// The log is a hash chain (data formats §6, [DF-17]): `seq` from 0 without gaps, `prev_hash` zero
/// then the previous `entry_hash`, `entry_hash` the `board_entry_hash` of the stored fields, and the
/// timestamp whole Unix seconds that round-trip through `created_at`.
#[sqlx::test(migrations = "db/migrations")]
async fn log_is_a_gapless_hash_chain(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, attempt) = db_board(&pool, &f).await;
    full_log(&board, &f).await;

    let rows = rows(&pool, attempt).await;
    let kinds: Vec<u8> = rows.iter().map(|r| kind_code(&r.kind)).collect();
    assert_eq!(kinds, [1, 4, 4, 4, 9, 9]);
    let served = head(&board).await;
    assert_eq!(served.len(), rows.len());
    let mut prev = B256::ZERO;
    for (i, (row, entry)) in rows.iter().zip(&served).enumerate() {
        assert_eq!(row.seq, i as i64);
        assert_eq!(row.prev_hash, prev.as_slice(), "prev_hash of {i}");
        assert!(row.whole_seconds, "created_at of {i} has a fraction");
        let timestamp = u64::try_from(row.unix_seconds).unwrap();
        let hash = board_entry_hash(
            i as u64,
            prev,
            kind_code(&row.kind),
            &row.payload,
            timestamp,
        );
        assert_eq!(row.entry_hash, hash.as_slice(), "entry_hash of {i}");
        assert_eq!(entry.timestamp, timestamp, "timestamp of {i}");
        prev = hash;
    }
}

/// Concurrent appends to one attempt still give one gapless chain (data formats §6, [DF-17]).
#[sqlx::test(migrations = "db/migrations")]
async fn concurrent_appends_give_one_chain(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, attempt) = db_board(&pool, &f).await;
    initialize(&board, &f).await;

    let tasks: Vec<_> = (0..16u16)
        .map(|to| {
            let board = board.clone();
            let m = message(&board, 1, B256::ZERO, to);
            tokio::spawn(async move { board.post_dkg_message(m, Submitter::Operator).await })
        })
        .collect();
    let mut seqs = Vec::new();
    for task in tasks {
        seqs.push(task.await.unwrap().unwrap().seq);
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=16).collect::<Vec<u64>>());

    let rows = rows(&pool, attempt).await;
    assert_eq!(rows.len(), 17);
    let mut prev = B256::ZERO;
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.seq, i as i64);
        assert_eq!(row.prev_hash, prev.as_slice(), "prev_hash of {i}");
        prev = B256::from_slice(&row.entry_hash);
    }
    verify_log(&head(&board).await, f.operator.address()).unwrap();
}

/// Every entry carries the operator's EIP-191 signature over its `entry_hash` (data formats §6);
/// Core's own entries have no submitter signature, an authority's DKG message has one ([DF-13]).
#[sqlx::test(migrations = "db/migrations")]
async fn entries_are_signed_by_the_operator(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, attempt) = db_board(&pool, &f).await;
    full_log(&board, &f).await;

    let rows = rows(&pool, attempt).await;
    for (i, row) in rows.iter().enumerate() {
        assert_eip191_by(
            B256::from_slice(&row.entry_hash),
            &row.signature,
            f.operator.address(),
        );
        let by_party = matches!(i, 2 | 3);
        assert_eq!(row.submitter_signature.is_some(), by_party, "entry {i}");
    }
}

/// Every append returns a receipt whose `seq`, `entry_hash` and `head_hash` match the log, signed
/// by the operator over `entry_hash` (data formats §6).
#[sqlx::test(migrations = "db/migrations")]
async fn receipts_match_the_log(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    let mut receipts = vec![initialize(&board, &f).await];
    for to in 0..3 {
        let m = message(&board, 0, B256::ZERO, to);
        let receipt = board
            .post_dkg_message(m, Submitter::Operator)
            .await
            .unwrap();
        let log = head(&board).await;
        assert_eq!(receipt.head_hash, log.last().unwrap().entry_hash);
        receipts.push(receipt);
    }

    let log = head(&board).await;
    assert_eq!(receipts.len(), log.len());
    for (receipt, entry) in receipts.iter().zip(&log) {
        assert_eq!(receipt.seq, entry.seq);
        assert_eq!(receipt.entry_hash, entry.entry_hash);
        assert_eq!(receipt.head_hash, entry.entry_hash, "head when issued");
        assert_eq!(receipt.signature, entry.signature);
        assert_eip191_by(receipt.entry_hash, &receipt.signature, f.operator.address());
    }
}

// ---- verify_log (DbBoard) ----

/// Applies `edit` to a copy of `log` and asserts that `verify_log` rejects it.
fn assert_rejected(
    log: &[BoardEntry],
    operator: Address,
    case: &str,
    edit: impl Fn(&mut Vec<BoardEntry>),
) {
    let mut changed = log.to_vec();
    edit(&mut changed);
    assert_ne!(changed, log, "{case}: the edit changed nothing");
    let verdict: Result<(), LogError> = verify_log(&changed, operator);
    assert!(verdict.is_err(), "{case}: accepted");
}

fn flip(bytes: &[u8]) -> Bytes {
    let mut b = bytes.to_vec();
    b[0] ^= 1;
    b.into()
}

/// `verify_log` accepts a served log and rejects one changed byte in any field of any entry, a
/// removed or reordered entry, and another operator (data formats §6, [DF-14]).
#[sqlx::test(migrations = "db/migrations")]
async fn verify_log_rejects_any_change(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    full_log(&board, &f).await;
    let log = head(&board).await;
    let operator = f.operator.address();
    verify_log(&log, operator).unwrap();

    for i in 0..log.len() {
        let case = |field: &str| format!("entry {i}, {field}");
        assert_rejected(&log, operator, &case("seq"), |l| l[i].seq += 1);
        assert_rejected(&log, operator, &case("prev_hash"), |l| {
            l[i].prev_hash.0[0] ^= 1
        });
        assert_rejected(&log, operator, &case("kind"), |l| l[i].kind ^= 1);
        assert_rejected(&log, operator, &case("payload"), |l| {
            let mut p = l[i].payload.to_vec();
            let last = p.len() - 1;
            p[last] ^= 1;
            l[i].payload = p.into();
        });
        assert_rejected(&log, operator, &case("timestamp"), |l| l[i].timestamp += 1);
        assert_rejected(&log, operator, &case("entry_hash"), |l| {
            l[i].entry_hash.0[0] ^= 1
        });
        assert_rejected(&log, operator, &case("signature"), |l| {
            l[i].signature = flip(&l[i].signature)
        });
        match &log[i].submitter_signature {
            Some(sig) => {
                let flipped = flip(sig);
                assert_rejected(&log, operator, &case("submitter_signature"), |l| {
                    l[i].submitter_signature = Some(flipped.clone())
                });
                assert_rejected(&log, operator, &case("no submitter_signature"), |l| {
                    l[i].submitter_signature = None
                });
            }
            None => {
                let sig = log[2].submitter_signature.clone();
                assert_rejected(&log, operator, &case("added submitter_signature"), |l| {
                    l[i].submitter_signature = sig.clone()
                });
            }
        }
    }
    assert_rejected(&log, operator, "first entry removed", |l| {
        l.remove(0);
    });
    assert_rejected(&log, operator, "middle entry removed", |l| {
        l.remove(2);
    });
    assert_rejected(&log, operator, "entries reordered", |l| l.swap(2, 3));
    assert!(
        verify_log(&log, f.k1_other.address()).is_err(),
        "another operator"
    );
}

// ---- party checks on DKG messages: [SM-32], [DF-13] (DbBoard) ----

/// [SM-32] [DF-13] A DKG message of a kind-1 (raw P-256) and of a kind-2 authority is appended with
/// its signature over `keccak256(payload)`, kept byte for byte, and its payload as submitted;
/// Core's own message (leaf zero) needs none.
#[sqlx::test(migrations = "db/migrations")]
async fn party_messages_are_appended_with_their_signature(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, attempt) = db_board(&pool, &f).await;
    initialize(&board, &f).await;

    let mut sent = Vec::new();
    for (who, party) in [(Who::P256, f.p256_party()), (Who::K1, f.k1_party())] {
        let m = message(&board, 0, party.leaf, BROADCAST);
        let sig = f.sign(who, &m);
        let submitter = Submitter::Party {
            signature: sig.clone(),
        };
        let receipt = board.post_dkg_message(m.clone(), submitter).await.unwrap();
        sent.push((receipt.seq, m, Some(sig)));
    }
    let own = message(&board, 0, B256::ZERO, 0);
    let receipt = board
        .post_dkg_message(own.clone(), Submitter::Operator)
        .await
        .unwrap();
    sent.push((receipt.seq, own, None));

    let rows = rows(&pool, attempt).await;
    for (seq, m, sig) in sent {
        let row = &rows[seq as usize];
        assert_eq!(kind_code(&row.kind), u8::from(BoardEntryKind::DkgMessage));
        assert_eq!(row.payload, m.abi_encode(), "payload of {seq}");
        assert_eq!(
            row.submitter_signature.as_deref(),
            sig.as_ref().map(|s| &s[..]),
            "submitter signature of {seq}"
        );
    }
}

/// [SM-32] A DKG message is refused, and nothing appended, when its leaf is not an authority of
/// the party list: an unknown leaf, a voter's leaf, Core's own leaf from outside (even with the
/// operator's signature), or the operator naming an authority's leaf.
#[sqlx::test(migrations = "db/migrations")]
async fn messages_from_outside_the_party_list_are_refused(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    initialize(&board, &f).await;
    let before = head(&board).await;
    let not_a_party = |e: &BoardError| matches!(e, BoardError::NotAParty);

    let unknown = message(&board, 0, B256::repeat_byte(0x55), BROADCAST);
    let voter = message(&board, 0, f.voter_leaf(), BROADCAST);
    let core = message(&board, 0, B256::ZERO, BROADCAST);
    let authority = message(&board, 0, f.k1_party().leaf, BROADCAST);
    let cases = [
        (
            "unknown leaf",
            unknown.clone(),
            f.by(Who::K1Other, &unknown),
        ),
        ("voter's leaf", voter.clone(), f.by(Who::K1Other, &voter)),
        (
            "Core's leaf from outside",
            core.clone(),
            f.by(Who::Operator, &core),
        ),
        (
            "operator naming an authority",
            authority,
            Submitter::Operator,
        ),
    ];
    for (case, m, submitter) in cases {
        let result = board.post_dkg_message(m, submitter).await;
        assert_refused_on_db(&board, result, not_a_party, &before, case).await;
    }
}

/// [DF-13] A DKG message naming an authority's leaf is refused, and nothing appended, without a
/// valid signature by that party over `keccak256(payload)`: another party's or a non-party's
/// signature, a signature over another payload (`session_id`, round or `to`), or none.
#[sqlx::test(migrations = "db/migrations")]
async fn messages_without_the_party_signature_are_refused(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    initialize(&board, &f).await;
    let before = head(&board).await;
    let invalid = |e: &BoardError| matches!(e, BoardError::InvalidSignature);

    for (who, other, outsider, party) in [
        (Who::P256, Who::K1, Who::P256Other, f.p256_party()),
        (Who::K1, Who::P256, Who::K1Other, f.k1_party()),
    ] {
        let m = message(&board, 1, party.leaf, 0);
        let mut other_session = m.clone();
        other_session.sessionId = session_id(U256::ZERO, Address::repeat_byte(0x77));
        let mut other_round = m.clone();
        other_round.round += 1;
        let mut other_to = m.clone();
        other_to.to = BROADCAST;
        let cases = [
            ("another party's signature", f.by(other, &m)),
            ("a non-party's signature", f.by(outsider, &m)),
            ("signed with another session_id", f.by(who, &other_session)),
            ("signed with another round", f.by(who, &other_round)),
            ("signed with another to", f.by(who, &other_to)),
            (
                "empty signature",
                Submitter::Party {
                    signature: Bytes::new(),
                },
            ),
        ];
        for (case, submitter) in cases {
            let case = format!("{who:?}: {case}");
            let result = board.post_dkg_message(m.clone(), submitter).await;
            assert_refused_on_db(&board, result, invalid, &before, &case).await;
        }
    }
}

/// [DF-21] [DF-13] A kind-3 (EOA) party is no DKG submitter: a message naming its leaf, with its
/// EIP-191 (`personal_sign`) signature over `keccak256(payload)`, is refused and nothing appended.
#[sqlx::test(migrations = "db/migrations")]
async fn kind_3_parties_cannot_submit_dkg_messages(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    let address = f.k1_other.address();
    let eoa = Party {
        leaf: leaf(Role::Authority, CredentialKind::Eoa, address.as_slice(), 1),
        kind: CredentialKind::Eoa.into(),
        credential: address.to_vec().into(),
    };
    board
        .initialize(
            f.config(),
            vec![eoa.clone(), f.core_party()],
            2,
            eligibility(),
        )
        .await
        .unwrap();
    let before = head(&board).await;

    let m = message(&board, 0, eoa.leaf, BROADCAST);
    let hash = keccak256(m.abi_encode());
    let signature: Bytes = f
        .k1_other
        .sign_hash(eth_signed_message_hash(hash))
        .unwrap()
        .to_vec()
        .into();
    assert_eip191_by(hash, &signature, address);
    let result = board
        .post_dkg_message(m, Submitter::Party { signature })
        .await;
    let invalid = |e: &BoardError| matches!(e, BoardError::InvalidSignature);
    assert_refused_on_db(&board, result, invalid, &before, "kind-3 party").await;
}

/// [DF-13] A DKG message for another attempt's `session_id`, validly signed by a party, is refused
/// and nothing appended.
#[sqlx::test(migrations = "db/migrations")]
async fn messages_of_another_session_are_refused(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    let (other_board, _) = db_board(&pool, &f).await;
    initialize(&board, &f).await;
    let before = head(&board).await;

    let m = message(&other_board, 0, f.p256_party().leaf, BROADCAST);
    let result = board.post_dkg_message(m.clone(), f.by(Who::P256, &m)).await;
    let wrong_session = |e: &BoardError| matches!(e, BoardError::InvalidPayload(_));
    assert_refused_on_db(&board, result, wrong_session, &before, "other session").await;
}

/// [SM-32] Membership is checked against the party list of the board's own configuration entry:
/// an authority of another board is refused.
#[sqlx::test(migrations = "db/migrations")]
async fn membership_is_the_boards_own_party_list(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    let (other_board, _) = db_board(&pool, &f).await;
    board
        .initialize(
            f.config(),
            vec![f.p256_party(), f.core_party()],
            2,
            eligibility(),
        )
        .await
        .unwrap();
    other_board
        .initialize(
            f.config(),
            vec![f.k1_party(), f.core_party()],
            2,
            eligibility(),
        )
        .await
        .unwrap();
    let before = head(&board).await;

    let m = message(&board, 0, f.k1_party().leaf, BROADCAST);
    let result = board.post_dkg_message(m.clone(), f.by(Who::K1, &m)).await;
    let not_a_party = |e: &BoardError| matches!(e, BoardError::NotAParty);
    assert_refused_on_db(&board, result, not_a_party, &before, "other board's party").await;

    let ok = message(&other_board, 0, f.k1_party().leaf, BROADCAST);
    other_board
        .post_dkg_message(ok.clone(), f.by(Who::K1, &ok))
        .await
        .unwrap();
}

// ---- serving the log: [DF-14], test election: [DF-15] (DbBoard) ----

/// [DF-14] The log reads back in order, from any `seq`, with the operator and submitter
/// signatures as stored, and `verify_log` passes on it.
#[sqlx::test(migrations = "db/migrations")]
async fn log_reads_back_from_any_seq(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, attempt) = db_board(&pool, &f).await;
    full_log(&board, &f).await;

    let rows = rows(&pool, attempt).await;
    let log = board.log(0).await.unwrap();
    assert_eq!(log.len(), rows.len());
    for (entry, row) in log.iter().zip(&rows) {
        assert_eq!(entry.seq, row.seq as u64);
        assert_eq!(entry.prev_hash.as_slice(), row.prev_hash);
        assert_eq!(entry.kind, kind_code(&row.kind));
        assert_eq!(entry.payload.as_ref(), row.payload);
        assert_eq!(entry.timestamp, row.unix_seconds as u64);
        assert_eq!(entry.entry_hash.as_slice(), row.entry_hash);
        assert_eq!(entry.signature.as_ref(), row.signature);
        assert_eq!(
            entry.submitter_signature.as_ref().map(|s| &s[..]),
            row.submitter_signature.as_deref()
        );
    }
    assert!(log[2].submitter_signature.is_some() && log[3].submitter_signature.is_some());
    verify_log(&log, f.operator.address()).unwrap();

    for from in 0..=log.len() {
        let tail = board.log(from as u64).await.unwrap();
        assert_eq!(tail, log[from..], "log from {from}");
    }
    assert!(board.log(100).await.unwrap().is_empty());
}

/// [DF-15] The configuration entry of every no-chain board is its first entry and decodes with
/// `testElection = true`, next to the configuration, party list, *t* and eligibility group given.
#[sqlx::test(migrations = "db/migrations")]
async fn configuration_entry_marks_a_test_election(pool: PgPool) {
    let f = Fixture::new().await;
    for parties in [f.parties(), vec![f.k1_party(), f.core_party()]] {
        let (board, attempt) = db_board(&pool, &f).await;
        board
            .initialize(f.config(), parties.clone(), 2, eligibility())
            .await
            .unwrap();
        let rows = rows(&pool, attempt).await;
        assert_eq!(
            kind_code(&rows[0].kind),
            u8::from(BoardEntryKind::Configuration)
        );
        let entry = Configuration::abi_decode(&rows[0].payload).unwrap();
        let expected = Configuration {
            config: f.config(),
            parties,
            t: 2,
            eligibility: eligibility(),
            testElection: true,
        };
        assert_eq!(entry, expected);
        assert_eq!(rows[0].payload, expected.abi_encode());
    }
}

/// The phase guards on the no-chain board, through `Closed` (contracts/Design.md §2.2–2.3).
#[sqlx::test(migrations = "db/migrations")]
async fn db_board_phase_guards_forward(pool: PgPool) {
    let f = Fixture::new().await;
    let now = Arc::new(AtomicI64::new(f.config().startTime as i64));
    let clock: Clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    generic_phase_guards_forward(
        &f,
        async || {
            let attempt = AttemptId::try_from(common::attempt(&pool).await).unwrap();
            DbBoard::with_clock(pool.clone(), f.operator.clone(), attempt, clock.clone())
        },
        async |_, at| now.store(at as i64, Ordering::SeqCst),
    )
    .await;
}

/// The terminal transitions on the no-chain board (contracts/Design.md §2.2–2.3).
#[sqlx::test(migrations = "db/migrations")]
async fn db_board_phase_guards_terminal(pool: PgPool) {
    let f = Fixture::new().await;
    generic_phase_guards_terminal(&f, async || db_board(&pool, &f).await.0).await;
}

/// A refused call leaves the no-chain log unchanged, in every phase (contracts/Design.md §2.3).
#[sqlx::test(migrations = "db/migrations")]
async fn refused_calls_append_nothing_to_the_log(pool: PgPool) {
    let f = Fixture::new().await;
    let (board, _) = db_board(&pool, &f).await;
    let wrong_phase = |e: &BoardError| matches!(e, BoardError::WrongPhase(_));
    for (accepted, refused) in [
        (None, ops_except(&[Op::Initialize])),
        (
            Some(Op::Initialize),
            vec![Op::Initialize, Op::Unlock, Op::Stop, Op::Fail],
        ),
        (Some(Op::PublishKeys), vec![Op::Stop, Op::Close]),
        (
            Some(Op::Unlock),
            vec![Op::DkgMessage, Op::PublishKeys, Op::Abort, Op::Fail],
        ),
        (Some(Op::Stop), vec![Op::Stop, Op::Cancel, Op::Unlock]),
    ] {
        if let Some(op) = accepted {
            call(&board, &f, op).await.unwrap();
        }
        let before = head(&board).await;
        for op in refused {
            let result = call(&board, &f, op).await;
            let case = format!("{op:?} after {accepted:?}");
            assert_refused_on_db(&board, result, wrong_phase, &before, &case).await;
        }
    }
}
/// The event stream of the no-chain board.
#[sqlx::test(migrations = "db/migrations")]
async fn db_board_events_resume(pool: PgPool) {
    let f = Fixture::new().await;
    generic_events_resume(&f, async || db_board(&pool, &f).await.0).await;
}
