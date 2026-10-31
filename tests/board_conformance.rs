//! Conformance tests: the `BulletinBoard` interface and the no-chain board's
//! hash-chained, signed log (`src/Design.md` §7, data formats §6, ADR-0067 point 1, BA-10), with
//! the Proposed rules of `rayshomar_core::bulletin` and `protocol::board`.
//!
//! Two groups:
//! - generic tests (`generic_*`) are written against `impl BulletinBoard` through a factory, so
//!   #38 and `EvmBoard` (#51) can run them on their boards: the phase guards and the event stream;
//! - `DbBoard` tests read the `board_entry` rows and the served log: the hash chain, the operator
//!   and submitter signatures, receipts, `verify_log`, the party checks and the test-election mark.
//!
//! Keys come from Foundry, never from the code under test: Anvil's key 0 is the operator, and the
//! parties use the keys of `test-vectors/signatures.json`. Needs `DATABASE_URL` (a role that may
//! `CREATE DATABASE`): `sqlx::test` creates a database per test and applies `db/migrations/`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, hex, keccak256};
use alloy_sol_types::SolValue;
use futures_util::StreamExt;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256Key};
use protocol::board::{
    BROADCAST, BoardEntry, Configuration, DkgMessage, Eligibility, LogError, PublishedKeys,
    Transition, TransitionAction, verify_log,
};
use protocol::encoding::{
    BlobRef, BoardEntryKind, CredentialKind, ElectionConfig, Party, board_entry_hash, session_id,
};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf};
use protocol::signature::{eth_signed_message_hash, recover, verify_p256};
use rayshomar_core::bulletin::{
    BoardError, BoardEvent, BulletinBoard, Cursor, DbBoard, Phase, Receipt, Submitter,
};
use rayshomar_core::secrets::{DevBackend, OperatorSigner, SecretBackend};
use sqlx::PgPool;
use uuid::Uuid;

const VECTORS: &str = include_str!("../test-vectors/signatures.json");

/// Anvil's (and Hardhat's) account 0: Core's operator.
const ANVIL_KEY_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_ADDRESS_0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

/// How long a stream must stay quiet to count as having no further event.
const QUIET: Duration = Duration::from_millis(300);
/// How long the next expected event may take.
const NEXT: Duration = Duration::from_secs(10);

// ---- keys and parties ----

fn vector_key(name: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == name)
        .unwrap()["private_key"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The secp256k1 signer of the key text `key` (the dev backend signs the raw digest, as a kind-2
/// credential does, [DF-21]).
async fn k1_signer(key: String) -> Arc<dyn OperatorSigner> {
    DevBackend::from_lookup(move |name| (name == "KEY").then(|| key.clone()))
        .signer(&"env:KEY".parse().unwrap())
        .await
        .unwrap()
}

fn p256_key(name: &str) -> P256Key {
    P256Key::from_slice(&hex::decode(vector_key(name)).unwrap()).unwrap()
}

/// `x‖y` of a P-256 key, its kind-1 credential.
fn p256_public(key: &P256Key) -> Vec<u8> {
    key.verifying_key().to_encoded_point(false).as_bytes()[1..].to_vec()
}

/// Who signs a DKG message in a test.
#[derive(Clone, Copy, Debug)]
enum Who {
    /// The kind-1 authority.
    P256,
    /// A P-256 key that is no party.
    P256Other,
    /// The kind-2 authority.
    K1,
    /// A secp256k1 key that is no party (also used as a voter).
    K1Other,
    /// Core's operator key.
    Operator,
}

struct Fixture {
    operator: Arc<dyn OperatorSigner>,
    p256: P256Key,
    p256_other: P256Key,
    k1: Arc<dyn OperatorSigner>,
    k1_other: Arc<dyn OperatorSigner>,
}

impl Fixture {
    async fn new() -> Self {
        let operator = k1_signer(ANVIL_KEY_0.to_owned()).await;
        assert_eq!(
            operator.address(),
            ANVIL_ADDRESS_0.parse::<Address>().unwrap()
        );
        Self {
            operator,
            p256: p256_key("p256"),
            p256_other: p256_key("p256_other"),
            k1: k1_signer(vector_key("secp256k1")).await,
            k1_other: k1_signer(vector_key("secp256k1_other")).await,
        }
    }

    fn p256_party(&self) -> Party {
        let xy = p256_public(&self.p256);
        Party {
            leaf: leaf(Role::Authority, CredentialKind::P256, &xy, 1),
            kind: CredentialKind::P256.into(),
            credential: xy.into(),
        }
    }

    fn k1_party(&self) -> Party {
        let address = self.k1.address();
        Party {
            leaf: leaf(
                Role::Authority,
                CredentialKind::Secp256k1,
                address.as_slice(),
                1,
            ),
            kind: CredentialKind::Secp256k1.into(),
            credential: address.to_vec().into(),
        }
    }

    fn core_party(&self) -> Party {
        Party {
            leaf: B256::ZERO,
            kind: CredentialKind::Secp256k1.into(),
            credential: self.operator.address().to_vec().into(),
        }
    }

    /// Both authorities, then Core-API as party *n*.
    fn parties(&self) -> Vec<Party> {
        vec![self.p256_party(), self.k1_party(), self.core_party()]
    }

    /// A voter's leaf: the outsider secp256k1 key registered as a voter.
    fn voter_leaf(&self) -> B256 {
        leaf(
            Role::Voter,
            CredentialKind::Secp256k1,
            self.k1_other.address().as_slice(),
            1,
        )
    }

    fn config(&self) -> ElectionConfig {
        ElectionConfig {
            electionRef: B256::repeat_byte(7),
            name: "Board conformance".into(),
            startTime: 1_900_000_000,
            endTime: 1_900_086_400,
            ballotTypeId: "single_choice/v1".into(),
            coreOperator: self.operator.address(),
            ..Default::default()
        }
    }

    /// Signs `keccak256(abi.encode(message))` as `who`, in the encoding of its kind ([DF-21]),
    /// and checks the signature with the verifiers already built.
    fn sign(&self, who: Who, message: &DkgMessage) -> Bytes {
        let hash = keccak256(message.abi_encode());
        match who {
            Who::P256 | Who::P256Other => {
                let key = if matches!(who, Who::P256) {
                    &self.p256
                } else {
                    &self.p256_other
                };
                let sig: P256Signature = key.sign_prehash(hash.as_slice()).unwrap();
                let sig = sig.normalize_s().unwrap_or(sig);
                let bytes = sig.to_bytes().to_vec();
                assert!(verify_p256(hash, &p256_public(key), &bytes));
                bytes.into()
            }
            Who::K1 | Who::K1Other | Who::Operator => {
                let signer = match who {
                    Who::K1 => &self.k1,
                    Who::K1Other => &self.k1_other,
                    _ => &self.operator,
                };
                let sig = signer.sign_hash(hash).unwrap();
                assert_eq!(recover(hash, &sig), Some(signer.address()));
                sig.to_vec().into()
            }
        }
    }

    /// `message` submitted by an authority with `who`'s signature.
    fn by(&self, who: Who, message: &DkgMessage) -> Submitter {
        Submitter::Party {
            signature: self.sign(who, message),
        }
    }
}

fn blob(n: u8) -> BlobRef {
    BlobRef {
        strategy: 1,
        hash: keccak256([n]),
        size: 1,
        uri: String::new(),
    }
}

fn eligibility() -> Eligibility {
    Eligibility {
        root: B256::repeat_byte(1),
        leafList: blob(1),
        registrationStats: blob(2),
        voterCount: 1,
        authorityCount: 2,
    }
}

fn keys() -> PublishedKeys {
    PublishedKeys {
        ek: blob(3),
        evk: blob(4),
        crs: blob(5),
        vks: vec![blob(6), blob(7), blob(8)],
        transcriptHash: B256::repeat_byte(9),
    }
}

/// A DKG message of `board` in `round` from `leaf` to `to`, with its bytes inline.
fn message(board: &impl BulletinBoard, round: u16, leaf: B256, to: u16) -> DkgMessage {
    let bytes = format!("round {round} from {leaf} to {to}").into_bytes();
    DkgMessage {
        sessionId: session_id(board.chain_id(), board.address()),
        round,
        leaf,
        to,
        data: BlobRef {
            strategy: 1,
            hash: keccak256(&bytes),
            size: bytes.len() as u64,
            uri: String::new(),
        },
        payload: bytes.into(),
    }
}

async fn initialize(board: &impl BulletinBoard, f: &Fixture) -> Receipt {
    board
        .initialize(f.config(), f.parties(), 2, eligibility())
        .await
        .unwrap()
}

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

// ---- generic: phase guards (contracts/Design.md §2.2–2.3) ----

/// A board operation, called with valid arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Initialize,
    DkgMessage,
    PublishKeys,
    Unlock,
    Stop,
    Close,
    Cancel,
    Abort,
    Fail,
}

const ALL: [Op; 9] = [
    Op::Initialize,
    Op::DkgMessage,
    Op::PublishKeys,
    Op::Unlock,
    Op::Stop,
    Op::Close,
    Op::Cancel,
    Op::Abort,
    Op::Fail,
];

async fn call(board: &impl BulletinBoard, f: &Fixture, op: Op) -> Result<Receipt, BoardError> {
    match op {
        Op::Initialize => {
            board
                .initialize(f.config(), f.parties(), 2, eligibility())
                .await
        }
        Op::DkgMessage => {
            let m = message(board, 0, B256::ZERO, BROADCAST);
            board.post_dkg_message(m, Submitter::Operator).await
        }
        Op::PublishKeys => board.publish_keys(keys()).await,
        Op::Unlock => board.unlock().await,
        Op::Stop => board.stop().await,
        Op::Close => board.close().await,
        Op::Cancel => board.cancel().await,
        Op::Abort => board.abort("dkg_aborted".into(), blob(10)).await,
        Op::Fail => board.fail("attestation_timeout".into()).await,
    }
}

/// Asserts that each of `ops` is refused for the phase `phase` and leaves it unchanged.
async fn assert_refused(board: &impl BulletinBoard, f: &Fixture, phase: Phase, ops: &[Op]) {
    for &op in ops {
        match call(board, f, op).await {
            Err(BoardError::WrongPhase(p)) => assert_eq!(p, phase, "{op:?}"),
            other => panic!("{op:?} in {phase:?}: {other:?}"),
        }
        assert_eq!(
            board.phase().await.unwrap(),
            phase,
            "{op:?} changed the phase"
        );
    }
}

/// Asserts that `op` succeeds and moves the board to `phase`.
async fn assert_moves(board: &impl BulletinBoard, f: &Fixture, op: Op, phase: Phase) {
    call(board, f, op)
        .await
        .unwrap_or_else(|e| panic!("{op:?}: {e:?}"));
    assert_eq!(board.phase().await.unwrap(), phase, "after {op:?}");
}

/// Every event `board` streams from the start, until the stream stays quiet.
async fn all_events(board: &impl BulletinBoard) -> Vec<BoardEvent> {
    let mut stream = board.events(None);
    let mut events = Vec::new();
    while let Ok(Some(item)) = tokio::time::timeout(QUIET, stream.next()).await {
        events.push(item.unwrap().1);
    }
    events
}

fn ops_except(allowed: &[Op]) -> Vec<Op> {
    ALL.into_iter().filter(|op| !allowed.contains(op)).collect()
}

/// The phase guards through `Locked`, `Open` and `Closed` (contracts/Design.md §2.2–2.3):
/// `initialize` once; DKG messages, `publish_keys` and `abort` only while `Locked`; `unlock` only
/// after `publish_keys`; `stop` and `close` only while `Open`; `fail` refused before `Closed`. A
/// refused call appends nothing: the board yields one event per accepted call.
async fn generic_phase_guards_forward<B: BulletinBoard>(f: &Fixture, make: impl AsyncFn() -> B) {
    for closing in [Op::Stop, Op::Close] {
        let board = make().await;
        assert_eq!(board.phase().await.unwrap(), Phase::Uninitialized);
        assert_refused(
            &board,
            f,
            Phase::Uninitialized,
            &ops_except(&[Op::Initialize]),
        )
        .await;
        assert_moves(&board, f, Op::Initialize, Phase::Locked).await;

        assert_refused(
            &board,
            f,
            Phase::Locked,
            &[Op::Initialize, Op::Unlock, Op::Stop, Op::Close, Op::Fail],
        )
        .await;
        assert_moves(&board, f, Op::DkgMessage, Phase::Locked).await;
        assert_moves(&board, f, Op::PublishKeys, Phase::Locked).await;
        assert_moves(&board, f, Op::Unlock, Phase::Open).await;

        assert_refused(
            &board,
            f,
            Phase::Open,
            &ops_except(&[Op::Stop, Op::Close, Op::Cancel]),
        )
        .await;
        assert_moves(&board, f, closing, Phase::Closed).await;

        assert_refused(&board, f, Phase::Closed, &ops_except(&[Op::Fail])).await;
        // 5 accepted calls: initialize, a DKG message, publish keys, unlock, stop or close.
        assert_eq!(
            all_events(&board).await.len(),
            5,
            "{closing:?}: one event per call"
        );
    }
}

/// Nothing is accepted after a terminal transition: `cancel` from `Locked` or `Open`, `abort` from
/// `Locked` (contracts/Design.md §2.2–2.3); a refused call appends nothing.
async fn generic_phase_guards_terminal<B: BulletinBoard>(f: &Fixture, make: impl AsyncFn() -> B) {
    for (path, end, phase) in [
        (&[][..], Op::Cancel, Phase::Cancelled),
        (
            &[Op::PublishKeys, Op::Unlock][..],
            Op::Cancel,
            Phase::Cancelled,
        ),
        (&[][..], Op::Abort, Phase::Failed),
    ] {
        let board = make().await;
        assert_moves(&board, f, Op::Initialize, Phase::Locked).await;
        for &op in path {
            call(&board, f, op).await.unwrap();
        }
        assert_moves(&board, f, end, phase).await;
        assert_refused(&board, f, phase, &ALL).await;
        let events = all_events(&board).await;
        assert_eq!(
            events.len(),
            2 + path.len(),
            "{path:?} {end:?}: one event per call"
        );
        let (action, data) = match end {
            Op::Abort => (TransitionAction::Abort, blob(10).abi_encode()),
            _ => (TransitionAction::Cancel, Vec::new()),
        };
        match events.last() {
            Some(BoardEvent::Transition(t)) => {
                assert_eq!(t.action, u8::from(action));
                assert_eq!(t.data.as_ref(), data);
            }
            other => panic!("last event {other:?}"),
        }
    }
}

/// The phase guards on the no-chain board, through `Closed` (contracts/Design.md §2.2–2.3).
#[sqlx::test(migrations = "db/migrations")]
async fn db_board_phase_guards_forward(pool: PgPool) {
    let f = Fixture::new().await;
    generic_phase_guards_forward(&f, async || db_board(&pool, &f).await.0).await;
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

// ---- generic: events ----

/// Reads the next `n` events of `stream`, each within [`NEXT`].
async fn take<S>(stream: &mut S, n: usize) -> Vec<(Cursor, BoardEvent)>
where
    S: futures_util::Stream<Item = Result<(Cursor, BoardEvent), BoardError>> + Unpin,
{
    let mut out = Vec::new();
    for i in 0..n {
        let item = tokio::time::timeout(NEXT, stream.next())
            .await
            .unwrap_or_else(|_| panic!("event {i} of {n} did not arrive"))
            .expect("the stream ended");
        out.push(item.unwrap());
    }
    out
}

/// Asserts that `stream` yields nothing more within [`QUIET`].
async fn assert_quiet<S>(stream: &mut S, case: &str)
where
    S: futures_util::Stream<Item = Result<(Cursor, BoardEvent), BoardError>> + Unpin,
{
    if let Ok(Some(item)) = tokio::time::timeout(QUIET, stream.next()).await {
        panic!("{case}: unexpected event {item:?}");
    }
}

/// Each append yields its event once, in order, with its content; a stream resumed from a cursor
/// continues after that event without loss or repeat, also for events appended later.
async fn generic_events_resume<B: BulletinBoard>(f: &Fixture, make: impl AsyncFn() -> B) {
    let board = make().await;
    let mut live = board.events(None);
    assert_quiet(&mut live, "before initialize").await;

    initialize(&board, f).await;
    let own = message(&board, 0, B256::ZERO, BROADCAST);
    board
        .post_dkg_message(own.clone(), Submitter::Operator)
        .await
        .unwrap();
    let theirs = message(&board, 0, f.k1_party().leaf, 0);
    board
        .post_dkg_message(theirs.clone(), f.by(Who::K1, &theirs))
        .await
        .unwrap();
    board.publish_keys(keys()).await.unwrap();
    board.unlock().await.unwrap();

    let events = take(&mut live, 5).await;
    match &events[0].1 {
        BoardEvent::Configured(c) => {
            assert_eq!((&c.config, &c.parties, c.t), (&f.config(), &f.parties(), 2));
            assert_eq!(c.eligibility, eligibility());
        }
        other => panic!("first event {other:?}"),
    }
    assert_eq!(events[1].1, BoardEvent::DkgMessage(own));
    assert_eq!(events[2].1, BoardEvent::DkgMessage(theirs));
    let transition = |action: TransitionAction, data: Vec<u8>| {
        BoardEvent::Transition(Transition {
            action: action.into(),
            reason: String::new(),
            data: data.into(),
        })
    };
    assert_eq!(
        events[3].1,
        transition(TransitionAction::PublishKeys, keys().abi_encode())
    );
    assert_eq!(
        events[4].1,
        transition(TransitionAction::Unlock, Vec::new())
    );
    assert_quiet(&mut live, "after five appends").await;

    // Resumed after the third event: the fourth and fifth, then what is appended later.
    let cursor = Cursor::from_bytes(events[2].0.as_bytes().to_vec());
    let mut resumed = board.events(Some(cursor));
    let again = take(&mut resumed, 2).await;
    assert_eq!(again, events[3..]);
    assert_quiet(&mut resumed, "resumed").await;

    board.stop().await.unwrap();
    let stop = transition(TransitionAction::Stop, Vec::new());
    assert_eq!(take(&mut live, 1).await[0].1, stop);
    assert_eq!(take(&mut resumed, 1).await[0].1, stop);
    assert_quiet(&mut live, "after stop").await;
    assert_quiet(&mut resumed, "resumed, after stop").await;

    // Resumed after the unlock: only the stop appended since.
    let last = events[4].0.clone();
    let mut tail = board.events(Some(last));
    assert_eq!(take(&mut tail, 1).await[0].1, stop);
    assert_quiet(&mut tail, "resumed after the last").await;

    let from_start: Vec<BoardEvent> = all_events(&board).await;
    assert_eq!(from_start.len(), 6);
}

/// The event stream of the no-chain board.
#[sqlx::test(migrations = "db/migrations")]
async fn db_board_events_resume(pool: PgPool) {
    let f = Fixture::new().await;
    generic_events_resume(&f, async || db_board(&pool, &f).await.0).await;
}
