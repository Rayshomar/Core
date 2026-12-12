//! Conformance tests: the shared suite of #38's rules (`tests/board_suite/rules.rs`) on `DbBoard`,
//! and the rules only the no-chain board has ([ballot submission §7](docs/protocols/ballot-submission.md),
//! data formats §6): the voter's signature ([BS-04], [DF-20], [DF-21]), the submitter signatures kept
//! byte for byte ([DF-13]) and `verify_log` over every kind ([DF-14]).
//!
//! The tests of the rules are pending until #146–#148 build them. Only the harness itself and the
//! clock, which this task builds, run now. Keys come from Foundry (`tests/board_suite/`). Needs
//! `DATABASE_URL` (a role that may `CREATE DATABASE`).

mod board_suite;
mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use board_suite::rules::*;
use board_suite::{keys, message, p256_public};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256Key};
use protocol::board::{
    Attestation, AttestationSubject, BROADCAST, Ballot, BallotStatus, BallotSubmission, BoardEntry,
    LogError, PartialDecryption, Transition, TransitionAction, verify_log, verify_submitter,
};
use protocol::encoding::{
    BoardEntryKind, CredentialKind, ballot_metadata, board_entry_hash,
    no_chain_ballot_signature_hash,
};
use protocol::ids::AttemptId;
use protocol::merkle::{Role, leaf, verify_proof};
use protocol::signature::{eth_signed_message_hash, recover, verify_pop};
use rayshomar_core::bulletin::{BoardError, BulletinBoard, DbBoard, Phase, Submitter};
use rayshomar_core::clock::Clock;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

const TEST_IPFS_URI: &str = "ipfs://bafkreiffuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuu";

// ---- the harness on DbBoard ----

/// The suite's harness on no-chain boards, each with a clock of its own.
struct DbHarness {
    pool: PgPool,
    cast: Cast,
    clocks: Mutex<HashMap<Address, Arc<AtomicI64>>>,
}

impl DbHarness {
    async fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cast: Cast::new().await,
            clocks: Mutex::default(),
        }
    }

    /// `by`'s signature over `hash` in the encoding of its credential kind ([DF-21]).
    fn sign(&self, by: Actor, hash: B256) -> Bytes {
        match by {
            Actor::P256Authority => raw_p256(&self.cast.f.p256, hash),
            Actor::EoaAuthority => self.sign_k1(by, eth_signed_message_hash(hash)),
            _ => self.sign_k1(by, hash),
        }
    }

    fn sign_k1(&self, by: Actor, hash: B256) -> Bytes {
        let signer = self.cast.signer(by).expect("a secp256k1 actor");
        signer.sign_hash(hash).unwrap().to_vec().into()
    }
}

/// Raw `r‖s` with low `s`, as `P256.verify` accepts it (kind 1, [DF-21]).
fn raw_p256(key: &P256Key, digest: impl AsRef<[u8]>) -> Bytes {
    let sig: P256Signature = key.sign_prehash(digest.as_ref()).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    sig.to_bytes().to_vec().into()
}

/// A WebAuthn assertion over `hash`, built as `contracts/script/SignatureVectors.s.sol` does: UP
/// and UV set, type `webauthn.get`, the challenge of `hash`, ABI-encoded as OpenZeppelin's
/// `WebAuthn.WebAuthnAuth` ([DF-21]).
fn webauthn(key: &P256Key, hash: B256) -> Bytes {
    use alloy_sol_types::{SolType, sol_data};

    let head = r#"{"type":"webauthn.get","#;
    let client_data = format!(
        r#"{head}"challenge":"{}","origin":"https://vote.rayshomar.example","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(hash)
    );
    let authenticator_data = [
        Sha256::digest(b"vote.rayshomar.example").as_slice(),
        &[0x05],
        &1u32.to_be_bytes(),
    ]
    .concat();
    let digest = Sha256::new()
        .chain_update(&authenticator_data)
        .chain_update(Sha256::digest(client_data.as_bytes()))
        .finalize();
    let rs = raw_p256(key, digest);
    <(
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<32>,
        sol_data::Uint<256>,
        sol_data::Uint<256>,
        sol_data::Bytes,
        sol_data::String,
    )>::abi_encode_params(&(
        B256::from_slice(&rs[..32]),
        B256::from_slice(&rs[32..]),
        U256::from(head.len()),
        U256::from(1),
        authenticator_data,
        client_data,
    ))
    .into()
}

/// The hash a voter signs on `board` ([DF-20]).
fn ballot_hash(board: &impl BulletinBoard, ballot: &BallotSubmission) -> B256 {
    let leaf = leaf(ballot.role, ballot.kind, &ballot.credential, ballot.weight);
    no_chain_ballot_signature_hash(
        &ballot_metadata(board.chain_id(), board.address(), leaf),
        keccak256(&ballot.bytes),
    )
}

impl BoardHarness for DbHarness {
    type Board = DbBoard;

    fn cast(&self) -> &Cast {
        &self.cast
    }

    async fn board(&self, election: &Election) -> DbBoard {
        let attempt = AttemptId::try_from(common::attempt(&self.pool).await).unwrap();
        let now = Arc::new(AtomicI64::new(election.start() as i64 - 100));
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let board = DbBoard::with_clock(
            self.pool.clone(),
            self.cast.f.operator.clone(),
            attempt,
            clock,
        );
        self.clocks.lock().unwrap().insert(board.address(), now);
        board
    }

    async fn set_time(&self, board: &DbBoard, at: u64) {
        self.clocks.lock().unwrap()[&board.address()].store(at as i64, Ordering::SeqCst);
    }

    async fn head(&self, board: &DbBoard) -> B256 {
        board
            .log(0)
            .await
            .unwrap()
            .last()
            .map_or(B256::ZERO, |e| e.entry_hash)
    }

    fn sign_ballot(&self, board: &DbBoard, by: Actor, ballot: &BallotSubmission) -> Bytes {
        self.sign(by, ballot_hash(board, ballot))
    }

    fn sign_attestation(&self, by: Actor, attestation: &Attestation) -> Bytes {
        self.sign(by, keccak256(attestation.abi_encode()))
    }

    fn sign_partial(&self, by: Actor, partial: &PartialDecryption) -> Submitter {
        Submitter::Party {
            signature: self.sign(by, keccak256(partial.abi_encode())),
        }
    }
}

// ---- what runs now: the harness and the clock ----

/// The harness signs what `protocol` accepts, so a refused call is the board's verdict: every
/// actor over a ballot, an attestation and a partial, a raw and a WebAuthn kind-1 voter, the proofs
/// lead to the root, and the leaves differ.
#[sqlx::test(migrations = "db/migrations")]
async fn the_harness_signs_what_protocol_accepts(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = h.board(&e).await;

    for by in [
        Actor::Voter(0),
        Actor::Voter(1),
        Actor::Voter(2),
        Actor::P256Authority,
        Actor::K1Authority,
    ] {
        let b = ballot(&h, &board, &e, by, 0);
        let leaf = cast.leaf(by);
        assert_eq!(
            leaf,
            protocol::merkle::leaf(b.role, b.kind, &b.credential, b.weight)
        );
        assert!(verify_proof(e.eligibility.root, leaf, &b.proof), "{by:?}");
        assert!(
            verify_pop(b.kind, &b.credential, ballot_hash(&board, &b), &b.signature),
            "{by:?}"
        );
    }

    let eoa = signed(
        &h,
        &board,
        Actor::EoaAuthority,
        draft(cast, Actor::EoaAuthority, Vec::new(), b"b"),
    );
    assert!(verify_pop(
        CredentialKind::Eoa,
        &eoa.credential,
        ballot_hash(&board, &eoa),
        &eoa.signature
    ));

    let voter = Kind1Voter::new(cast);
    let b = voter.draft(&e, b"b");
    let hash = ballot_hash(&board, &b);
    assert!(verify_pop(
        b.kind,
        &b.credential,
        hash,
        &raw_p256(&voter.key, hash)
    ));
    let assertion = webauthn(&voter.key, hash);
    assert!(verify_pop(b.kind, &b.credential, hash, &assertion));
    let longer: Vec<u8> = [&assertion[..], &[0]].concat();
    assert!(
        verify_pop(b.kind, &b.credential, hash, &longer),
        "bytes appended to an assertion leave it valid (DF-22)"
    );

    for i in 0..3 {
        let a = attestation(
            &board,
            cast.address(Actor::Verifier(i)),
            AttestationSubject::Tally,
            tally_hash(),
        );
        let sig = h.sign_attestation(Actor::Verifier(i), &a);
        assert_eq!(
            recover(keccak256(a.abi_encode()), &sig),
            Some(cast.address(Actor::Verifier(i)))
        );
    }

    for (by, party) in [
        (Actor::P256Authority, cast.f.p256_party()),
        (Actor::K1Authority, cast.f.k1_party()),
    ] {
        assert_eq!(party.leaf, cast.leaf(by));
        let p = partial(&board, party.leaf, 0);
        let Submitter::Party { signature } = h.sign_partial(by, &p) else {
            panic!("{by:?}");
        };
        assert!(
            verify_submitter(&party, &p.abi_encode(), &signature),
            "{by:?}"
        );
    }

    let mut leaves = e.leaves.clone();
    leaves.extend([
        cast.leaf(Actor::Outsider),
        cast.leaf(Actor::EoaAuthority),
        B256::ZERO,
    ]);
    for (i, a) in leaves.iter().enumerate() {
        assert!(leaves[i + 1..].iter().all(|b| a != b), "leaf {i} repeats");
    }
    let times = [
        e.start(),
        e.end(),
        e.posted(),
        e.opened(),
        e.verification_deadline(),
        e.attestation_deadline(),
        e.decryption_deadline(),
        e.result_deadline(),
    ];
    assert!(times.is_sorted(), "{times:?}");
}

/// An entry's timestamp comes from the board's clock: the injected one, and `DbBoard::new` keeps
/// the system clock (data formats §6).
#[sqlx::test(migrations = "db/migrations")]
async fn entries_take_their_time_from_the_clock(pool: PgPool) {
    let h = DbHarness::new(pool.clone()).await;
    let e = Election::new(h.cast(), Rules::default());
    let board = h.board(&e).await;
    h.set_time(&board, 1_900_000_123).await;
    board
        .initialize(
            e.config.clone(),
            e.parties.clone(),
            e.t,
            e.eligibility.clone(),
        )
        .await
        .unwrap();
    h.set_time(&board, 1_900_000_456).await;
    board.publish_keys(keys()).await.unwrap();
    let log = board.log(0).await.unwrap();
    assert_eq!(log[0].timestamp, 1_900_000_123);
    assert_eq!(log[1].timestamp, 1_900_000_456);
    verify_log(&log, h.cast().f.operator.address()).unwrap();

    let attempt = AttemptId::try_from(common::attempt(&pool).await).unwrap();
    let board = DbBoard::new(pool, h.cast().f.operator.clone(), attempt);
    let before = rayshomar_core::clock::system_clock()() as u64;
    board
        .initialize(
            e.config.clone(),
            e.parties.clone(),
            e.t,
            e.eligibility.clone(),
        )
        .await
        .unwrap();
    let at = board.log(0).await.unwrap()[0].timestamp;
    let after = rayshomar_core::clock::system_clock()() as u64;
    assert!((before..=after).contains(&at), "{before} {at} {after}");
}

/// [`reseal`] leaves a valid log valid, so a log it rejects is rejected for the edit.
#[sqlx::test(migrations = "db/migrations")]
async fn resealing_keeps_a_log_valid(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let e = Election::new(h.cast(), Rules::default());
    let board = locked(&h, &e).await;
    let own = message(&board, 0, B256::ZERO, BROADCAST);
    board
        .post_dkg_message(own, Submitter::Operator)
        .await
        .unwrap();
    board.publish_keys(keys()).await.unwrap();
    let log = board.log(0).await.unwrap();
    let operator = h.cast().f.operator.address();
    assert_eq!(reseal(&h, &log, 1, |_| {}), log);
    let changed = reseal(&h, &log, 1, |entry| entry.timestamp += 1);
    assert_ne!(changed, log);
    verify_log(&changed, operator).unwrap();
    assert_eq!(
        verify_log(&reseal(&h, &log, 1, |entry| entry.kind = 9), operator),
        Err(LogError::Payload { seq: 1 })
    );
}

// ---- the suite on DbBoard ----

/// [BS-03] Eligibility.
#[sqlx::test(migrations = "db/migrations")]
async fn eligibility(pool: PgPool) {
    generic_eligibility(&DbHarness::new(pool).await).await;
}

/// [BS-13] [SM-35] Party leaves cannot vote.
#[sqlx::test(migrations = "db/migrations")]
async fn party_leaves_cannot_vote(pool: PgPool) {
    generic_party_leaves_cannot_vote(&DbHarness::new(pool).await).await;
}

/// [BS-14] The voting window.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_window(pool: PgPool) {
    generic_ballot_window(&DbHarness::new(pool).await).await;
}

/// [BS-15] [BS-23] The ballot cap.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_cap(pool: PgPool) {
    generic_ballot_cap(&DbHarness::new(pool).await).await;
}

/// [BS-16] Re-voting under `single`.
#[sqlx::test(migrations = "db/migrations")]
async fn revote_single(pool: PgPool) {
    generic_revote_single(&DbHarness::new(pool).await).await;
}

/// (Contracts §2.1) The ballot records and their events.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_records(pool: PgPool) {
    generic_ballot_records(&DbHarness::new(pool).await).await;
}

/// [SM-36] The phases of `post_verification`.
#[sqlx::test(migrations = "db/migrations")]
async fn status_phases(pool: PgPool) {
    generic_status_phases(&DbHarness::new(pool).await).await;
}

/// [SM-36] Final statuses never change.
#[sqlx::test(migrations = "db/migrations")]
async fn final_statuses_never_change(pool: PgPool) {
    generic_final_statuses_never_change(&DbHarness::new(pool).await).await;
}

/// [SM-36] Batches are all or nothing.
#[sqlx::test(migrations = "db/migrations")]
async fn status_batches(pool: PgPool) {
    generic_status_batches(&DbHarness::new(pool).await).await;
}

/// (Contracts §2.2) The times of `close` and `stop`.
#[sqlx::test(migrations = "db/migrations")]
async fn close_and_stop_times(pool: PgPool) {
    generic_close_and_stop_times(&DbHarness::new(pool).await).await;
}

/// (Contracts §2.2–2.3) [SM-36] `post_tally`.
#[sqlx::test(migrations = "db/migrations")]
async fn post_tally(pool: PgPool) {
    generic_post_tally(&DbHarness::new(pool).await).await;
}

/// [TD-15] [DF-13] Tally attestations.
#[sqlx::test(migrations = "db/migrations")]
async fn tally_attestations(pool: PgPool) {
    generic_tally_attestations(&DbHarness::new(pool).await).await;
}

/// [TD-15] The times of a tally attestation.
#[sqlx::test(migrations = "db/migrations")]
async fn tally_attestation_times(pool: PgPool) {
    generic_tally_attestation_times(&DbHarness::new(pool).await).await;
}

/// [TD-04] The gate needs *q* distinct attestations.
#[sqlx::test(migrations = "db/migrations")]
async fn gate_needs_q_attestations(pool: PgPool) {
    generic_gate_needs_q_attestations(&DbHarness::new(pool).await).await;
}

/// [TD-05] The gate needs `min_counted`.
#[sqlx::test(migrations = "db/migrations")]
async fn gate_needs_min_counted(pool: PgPool) {
    generic_gate_needs_min_counted(&DbHarness::new(pool).await).await;
}

/// [TD-11] [SM-21] Core-API's partial comes first.
#[sqlx::test(migrations = "db/migrations")]
async fn core_partial_first(pool: PgPool) {
    generic_core_partial_first(&DbHarness::new(pool).await).await;
}

/// [TD-12] [SM-33] [TD-13] [SM-34] One partial per party.
#[sqlx::test(migrations = "db/migrations")]
async fn one_partial_per_party(pool: PgPool) {
    generic_one_partial_per_party(&DbHarness::new(pool).await).await;
}

/// [SM-32] [DF-13] The party checks of a partial.
#[sqlx::test(migrations = "db/migrations")]
async fn partial_party_checks(pool: PgPool) {
    generic_partial_party_checks(&DbHarness::new(pool).await).await;
}

/// [SM-32] [DF-21] A kind-3 party has no partial.
#[sqlx::test(migrations = "db/migrations")]
async fn kind_3_party_cannot_post_a_partial(pool: PgPool) {
    generic_kind_3_party_cannot_post_a_partial(&DbHarness::new(pool).await).await;
}

/// (BA-23) The decryption deadline of a partial.
#[sqlx::test(migrations = "db/migrations")]
async fn partial_deadline(pool: PgPool) {
    generic_partial_deadline(&DbHarness::new(pool).await).await;
}

/// [SM-32] The party list is the board's own.
#[sqlx::test(migrations = "db/migrations")]
async fn partial_party_list_is_the_boards(pool: PgPool) {
    generic_partial_party_list_is_the_boards(&DbHarness::new(pool).await).await;
}

/// [TD-13] [SM-34] Partials count by party.
#[sqlx::test(migrations = "db/migrations")]
async fn partials_count_by_party(pool: PgPool) {
    generic_partials_count_by_party(&DbHarness::new(pool).await).await;
}

/// [SM-22] [TD-15] [DF-13] Result attestations.
#[sqlx::test(migrations = "db/migrations")]
async fn result_attestations(pool: PgPool) {
    generic_result_attestations(&DbHarness::new(pool).await).await;
}

/// [SM-22] The result deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn result_attestation_deadline(pool: PgPool) {
    generic_result_attestation_deadline(&DbHarness::new(pool).await).await;
}

/// [SM-22] `post_result`.
#[sqlx::test(migrations = "db/migrations")]
async fn post_result(pool: PgPool) {
    generic_post_result(&DbHarness::new(pool).await).await;
}

/// (Contracts §2.2, §2.4) An unknown failure reason.
#[sqlx::test(migrations = "db/migrations")]
async fn fail_unknown_reason(pool: PgPool) {
    generic_fail_unknown_reason(&DbHarness::new(pool).await).await;
}

/// [BS-24] `verification_timeout`.
#[sqlx::test(migrations = "db/migrations")]
async fn fail_verification_timeout(pool: PgPool) {
    generic_fail_verification_timeout(&DbHarness::new(pool).await).await;
}

/// (BA-16) `attestation_timeout`.
#[sqlx::test(migrations = "db/migrations")]
async fn fail_attestation_timeout(pool: PgPool) {
    generic_fail_attestation_timeout(&DbHarness::new(pool).await).await;
}

/// [SM-23] `threshold_not_reached`.
#[sqlx::test(migrations = "db/migrations")]
async fn fail_threshold_not_reached(pool: PgPool) {
    generic_fail_threshold_not_reached(&DbHarness::new(pool).await).await;
}

/// [SM-23] `invalid_partials`.
#[sqlx::test(migrations = "db/migrations")]
async fn fail_invalid_partials(pool: PgPool) {
    generic_fail_invalid_partials(&DbHarness::new(pool).await).await;
}

/// (BA-23) `post_partial_verification` opens no `fail`.
#[sqlx::test(migrations = "db/migrations")]
async fn partial_verification_opens_no_fail(pool: PgPool) {
    generic_partial_verification_opens_no_fail(&DbHarness::new(pool).await).await;
}

// ---- the voter's signature (DbBoard) ----

/// A kind-1 voter of the tree, signing with its P-256 key: the suite's other P-256 key.
struct Kind1Voter {
    key: P256Key,
    credential: Bytes,
}

impl Kind1Voter {
    fn new(cast: &Cast) -> Self {
        Self {
            key: cast.f.p256_other.clone(),
            credential: p256_public(&cast.f.p256_other).into(),
        }
    }

    fn leaf(&self) -> B256 {
        leaf(Role::Voter, CredentialKind::P256, &self.credential, 1)
    }

    /// Its ballot of `bytes`, with its proof in `e`, unsigned.
    fn draft(&self, e: &Election, bytes: &[u8]) -> BallotSubmission {
        BallotSubmission {
            role: Role::Voter,
            kind: CredentialKind::P256,
            credential: self.credential.clone(),
            weight: 1,
            proof: e.proof(self.leaf()),
            bytes: Bytes::copy_from_slice(bytes),
            signature: Bytes::new(),
        }
    }
}

/// The leaf of the suite's outsider key as a kind-3 voter.
fn kind_3_leaf(cast: &Cast) -> B256 {
    leaf(
        Role::Voter,
        CredentialKind::Eoa,
        cast.address(Actor::Outsider).as_slice(),
        1,
    )
}

/// The election of these tests: the kind-1 and kind-3 voters are in its tree too.
fn election(cast: &Cast) -> Election {
    Election::with_leaves(
        cast,
        Rules::default(),
        &[Kind1Voter::new(cast).leaf(), kind_3_leaf(cast)],
    )
}

/// The last entry of `board`'s log, which must be the ballot `sent`, signed as sent.
async fn assert_stored(board: &DbBoard, sent: &BallotSubmission, index: u64, case: &str) {
    let log = board.log(0).await.unwrap();
    let entry = log.last().unwrap();
    assert_eq!(entry.kind, u8::from(BoardEntryKind::Ballot), "{case}");
    assert_eq!(
        entry.submitter_signature.as_ref(),
        Some(&sent.signature),
        "{case}: the signature byte for byte"
    );
    let stored = Ballot::abi_decode(&entry.payload).unwrap();
    assert_eq!(stored.index, index, "{case}");
    assert_eq!(
        stored.leaf,
        leaf(sent.role, sent.kind, &sent.credential, sent.weight),
        "{case}"
    );
    assert_eq!(stored.payloadHash, keccak256(&sent.bytes), "{case}");
    assert_eq!(stored.role, u8::from(sent.role), "{case}");
    assert_eq!(stored.kind, u8::from(sent.kind), "{case}");
    assert_eq!(stored.weight, sent.weight, "{case}");
    assert_eq!(stored.credential, sent.credential, "{case}");
    assert_eq!(stored.merkleProof, sent.proof, "{case}");
    assert_eq!(stored.data.hash, keccak256(&sent.bytes), "{case}");
    assert_eq!(stored.payload, sent.bytes, "{case}");
}

/// [BS-04] [DF-20] [DF-21] A ballot is accepted with a kind-1 raw, a kind-1 WebAuthn and a kind-2
/// signature over `no_chain_ballot_signature_hash(ballot_metadata(0, board_id, leaf),
/// keccak256(bytes))`, and the entry keeps it byte for byte.
#[sqlx::test(migrations = "db/migrations")]
async fn ballots_are_accepted_with_each_signature_kind(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = open(&h, &e).await;
    let voter = Kind1Voter::new(cast);

    let mut raw = voter.draft(&e, b"raw");
    raw.signature = raw_p256(&voter.key, ballot_hash(&board, &raw));
    accepted(board.submit_ballot(raw.clone()), "kind 1, raw").await;
    assert_stored(&board, &raw, 0, "kind 1, raw").await;
    let rejected = batch(&[(0, BallotStatus::Rejected, REASON)]);
    accepted(board.post_verification(rejected), "reject").await;

    let mut assertion = voter.draft(&e, b"webauthn");
    assertion.signature = webauthn(&voter.key, ballot_hash(&board, &assertion));
    accepted(board.submit_ballot(assertion.clone()), "kind 1, WebAuthn").await;
    assert_stored(&board, &assertion, 1, "kind 1, WebAuthn").await;

    let k1 = ballot(&h, &board, &e, Actor::Voter(0), 0);
    accepted(board.submit_ballot(k1.clone()), "kind 2").await;
    assert_stored(&board, &k1, 2, "kind 2").await;
}

/// [BS-04] [DF-20] [DF-21] A ballot is refused without a signature, with another key's, over another
/// payload hash, and over the metadata of another board or another leaf.
#[sqlx::test(migrations = "db/migrations")]
async fn ballots_without_the_voters_signature_are_refused(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = open(&h, &e).await;
    let voter = Kind1Voter::new(cast);
    let chain = board.chain_id();
    let id = board.address();

    let p256_draft = voter.draft(&e, b"bytes");
    let k1_draft = draft(
        cast,
        Actor::Voter(0),
        e.proof(cast.leaf(Actor::Voter(0))),
        b"bytes",
    );
    let sign_p256 = |hash: B256| raw_p256(&voter.key, hash);
    let sign_k1 = |hash: B256| h.sign(Actor::Voter(0), hash);
    type Sign<'a> = &'a dyn Fn(B256) -> Bytes;
    let cases: [(&BallotSubmission, Sign<'_>, Bytes); 2] = [
        (
            &p256_draft,
            &sign_p256,
            raw_p256(&cast.f.p256, ballot_hash(&board, &p256_draft)),
        ),
        (
            &k1_draft,
            &sign_k1,
            h.sign(Actor::Voter(1), ballot_hash(&board, &k1_draft)),
        ),
    ];
    for (draft, sign, by_another_key) in cases {
        let own = leaf(draft.role, draft.kind, &draft.credential, draft.weight);
        let payload = keccak256(&draft.bytes);
        let metadata = |bbsc, leaf| ballot_metadata(chain, bbsc, leaf);
        let hash_of = |m: Vec<u8>, p| no_chain_ballot_signature_hash(&m, p);
        let signatures = [
            ("no signature", Bytes::new()),
            ("another key", by_another_key),
            (
                "another payload hash",
                sign(hash_of(metadata(id, own), keccak256(b"other"))),
            ),
            (
                "another board's metadata",
                sign(hash_of(metadata(Address::repeat_byte(0x77), own), payload)),
            ),
            (
                "another leaf's metadata",
                sign(hash_of(metadata(id, B256::repeat_byte(0x55)), payload)),
            ),
            ("the bare payload hash", sign(payload)),
        ];
        for (case, signature) in signatures {
            let case = format!("{:?}: {case}", draft.kind);
            let mut b = draft.clone();
            b.signature = signature;
            refused!(
                &h,
                &board,
                board.submit_ballot(b),
                BoardError::InvalidSignature,
                &case
            );
        }
    }
    // Both voters could still vote: nothing above counted.
    let mut b = p256_draft.clone();
    b.signature = sign_p256(ballot_hash(&board, &b));
    accepted(board.submit_ballot(b), "kind 1").await;
    let mut b = k1_draft.clone();
    b.signature = sign_k1(ballot_hash(&board, &b));
    accepted(board.submit_ballot(b), "kind 2").await;
}

/// [DF-21] [BS-04] A kind-3 leaf of the tree has no ballot signature in no-chain mode: its EIP-191
/// signature and a raw one are both refused (❓ in #38's comment).
#[sqlx::test(migrations = "db/migrations")]
async fn kind_3_voters_have_no_ballot_signature(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = open(&h, &e).await;

    let address = cast.address(Actor::Outsider);
    let unsigned = BallotSubmission {
        role: Role::Voter,
        kind: CredentialKind::Eoa,
        credential: address.to_vec().into(),
        weight: 1,
        proof: e.proof(kind_3_leaf(cast)),
        bytes: b"bytes".into(),
        signature: Bytes::new(),
    };
    let hash = ballot_hash(&board, &unsigned);
    for (case, signature) in [
        ("EIP-191", h.sign(Actor::EoaAuthority, hash)),
        ("raw", h.sign(Actor::Outsider, hash)),
    ] {
        let mut b = unsigned.clone();
        b.signature = signature;
        refused!(
            &h,
            &board,
            board.submit_ballot(b),
            BoardError::InvalidSignature,
            case
        );
    }
}

/// [DF-22] [BS-15] [BS-16] The ballot rules are told by the leaf and the log, never by signature
/// bytes: another encoding of the same assertion is not a new ballot under `single`, a byte-identical
/// resubmission after a rejection is a new one, and each counts against the cap.
#[sqlx::test(migrations = "db/migrations")]
async fn ballot_rules_never_read_signature_bytes(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = open(&h, &e).await;
    let voter = Kind1Voter::new(cast);

    let mut first = voter.draft(&e, b"bytes");
    first.signature = webauthn(&voter.key, ballot_hash(&board, &first));
    let mut reencoded = first.clone();
    reencoded.signature = [&first.signature[..], &[0]].concat().into();
    let reject = |index| batch(&[(index, BallotStatus::Rejected, REASON)]);

    accepted(board.submit_ballot(first.clone()), "the first").await;
    refused!(
        &h,
        &board,
        board.submit_ballot(reencoded.clone()),
        BoardError::RevotePolicy,
        "another encoding, the first pending"
    );
    accepted(board.post_verification(reject(0)), "reject").await;

    accepted(
        board.submit_ballot(first.clone()),
        "byte-identical, the first rejected",
    )
    .await;
    assert_stored(&board, &first, 1, "byte-identical").await;
    accepted(board.post_verification(reject(1)), "reject").await;

    accepted(
        board.submit_ballot(reencoded.clone()),
        "another encoding, under the cap",
    )
    .await;
    assert_stored(&board, &reencoded, 2, "another encoding").await;
    accepted(board.post_verification(reject(2)), "reject").await;

    refused!(
        &h,
        &board,
        board.submit_ballot(first),
        BoardError::CapReached,
        "the cap, however encoded"
    );
}

// ---- submitter signatures in the log (DbBoard) ----

/// The entries of `log` of `kind`.
fn of_kind(log: &[BoardEntry], kind: BoardEntryKind) -> Vec<&BoardEntry> {
    log.iter().filter(|e| e.kind == u8::from(kind)).collect()
}

/// [DF-13] Partials and tally attestations keep their submitter signatures byte for byte; Core's own
/// entries have none.
#[sqlx::test(migrations = "db/migrations")]
async fn partials_and_attestations_keep_their_signatures(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = tallying(&h, &e, 1).await;

    let mut attestation_signatures = Vec::new();
    for i in 0..2 {
        let by = Actor::Verifier(i);
        let a = attestation(
            &board,
            cast.address(by),
            AttestationSubject::Tally,
            tally_hash(),
        );
        let signature = h.sign_attestation(by, &a);
        accepted(board.attest(a, signature.clone()), "attest").await;
        attestation_signatures.push(Some(signature));
    }
    accepted(core_partial(&board, 0), "Core-API").await;
    let mut partial_signatures = vec![None];
    for by in [Actor::P256Authority, Actor::K1Authority] {
        let p = partial(&board, cast.leaf(by), 0);
        let submitter = h.sign_partial(by, &p);
        let Submitter::Party { signature } = &submitter else {
            panic!("{by:?}");
        };
        partial_signatures.push(Some(signature.clone()));
        accepted(board.post_partial(p, submitter), "an authority").await;
    }

    let log = board.log(0).await.unwrap();
    let signatures = |kind| -> Vec<Option<Bytes>> {
        of_kind(&log, kind)
            .iter()
            .map(|e| e.submitter_signature.clone())
            .collect()
    };
    assert_eq!(
        signatures(BoardEntryKind::TallyAttestation),
        attestation_signatures
    );
    assert_eq!(
        signatures(BoardEntryKind::PartialDecryption),
        partial_signatures
    );
    for kind in [
        BoardEntryKind::Configuration,
        BoardEntryKind::BallotVerification,
        BoardEntryKind::CipherTally,
        BoardEntryKind::Transition,
    ] {
        assert!(signatures(kind).iter().all(Option::is_none), "{kind:?}");
    }
    verify_log(&log, cast.f.operator.address()).unwrap();
}

// ---- verify_log over every kind (DbBoard) ----

/// `log` with `edit` applied to entry `at`, and the chain and operator signatures rebuilt from it
/// on, so only what `edit` changed can be wrong.
fn reseal(
    h: &DbHarness,
    log: &[BoardEntry],
    at: usize,
    edit: impl FnOnce(&mut BoardEntry),
) -> Vec<BoardEntry> {
    let mut log = log.to_vec();
    edit(&mut log[at]);
    for i in at..log.len() {
        let prev = if i == 0 {
            B256::ZERO
        } else {
            log[i - 1].entry_hash
        };
        let entry = &mut log[i];
        entry.prev_hash = prev;
        entry.entry_hash =
            board_entry_hash(entry.seq, prev, entry.kind, &entry.payload, entry.timestamp);
        entry.signature = h
            .cast()
            .f
            .operator
            .sign_eip191(entry.entry_hash)
            .unwrap()
            .to_vec()
            .into();
    }
    log
}

/// Asserts that `verify_log` rejects `log` with `edit` applied to entry `at`, for what `edit`
/// changed: not its chain or its operator signatures.
fn assert_log_rejected(
    h: &DbHarness,
    log: &[BoardEntry],
    at: usize,
    case: &str,
    edit: impl FnOnce(&mut BoardEntry),
) {
    let changed = reseal(h, log, at, edit);
    assert_ne!(changed, log, "{case}: the edit changed nothing");
    match verify_log(&changed, h.cast().f.operator.address()) {
        Ok(()) => panic!("{case}: accepted"),
        Err(LogError::Chain { .. } | LogError::EntryHash { .. })
        | Err(LogError::OperatorSignature { .. }) => panic!("{case}: reseal is wrong"),
        Err(_) => {}
    }
}

fn flip(bytes: &[u8]) -> Bytes {
    let mut b = bytes.to_vec();
    b[0] ^= 1;
    b.into()
}

/// The position in `log` of the first entry of `kind`.
fn first_of(log: &[BoardEntry], kind: BoardEntryKind) -> usize {
    log.iter()
        .position(|e| e.kind == u8::from(kind))
        .unwrap_or_else(|| panic!("no {kind:?} entry"))
}

/// [DF-14] [DF-13] [BS-03] [BS-04] `verify_log` accepts a log with ballots and verifications, and
/// rejects a ballot whose signature, proof or signer is wrong, and a submitter signature on a
/// verification.
#[sqlx::test(migrations = "db/migrations")]
async fn verify_log_checks_ballots(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = election(cast);
    let board = with_ballots(&h, &e, 2).await;
    let verified = batch(&[(0, BallotStatus::Verified, 0)]);
    accepted(board.post_verification(verified), "verify").await;

    let log = board.log(0).await.unwrap();
    verify_log(&log, cast.f.operator.address()).unwrap();
    let at = first_of(&log, BoardEntryKind::Ballot);
    let sig = log[at].submitter_signature.clone().unwrap();
    let stored = Ballot::abi_decode(&log[at].payload).unwrap();

    assert_log_rejected(&h, &log, at, "no signature", |entry| {
        entry.submitter_signature = None
    });
    assert_log_rejected(&h, &log, at, "a changed signature", |entry| {
        entry.submitter_signature = Some(flip(&sig))
    });
    let signed_hash = no_chain_ballot_signature_hash(
        &ballot_metadata(board.chain_id(), board.address(), stored.leaf),
        stored.payloadHash,
    );
    let by_other = h.sign(Actor::Voter(1), signed_hash);
    assert_log_rejected(&h, &log, at, "another key's signature", |entry| {
        entry.submitter_signature = Some(by_other)
    });

    let with_payload = |change: &dyn Fn(&mut Ballot)| {
        let mut b = stored.clone();
        change(&mut b);
        b.abi_encode()
    };
    let wrong_proof = with_payload(&|b| b.merkleProof[0].0[0] ^= 1);
    assert_log_rejected(&h, &log, at, "a wrong proof", |entry| {
        entry.payload = wrong_proof.into()
    });
    let no_proof = with_payload(&|b| b.merkleProof.clear());
    assert_log_rejected(&h, &log, at, "no proof", |entry| {
        entry.payload = no_proof.into()
    });
    let other_bytes = with_payload(&|b| b.payload = b"other".into());
    assert_log_rejected(&h, &log, at, "other bytes", |entry| {
        entry.payload = other_bytes.into()
    });

    // The next voter's fields and proof under the first's signature: a wrong signer.
    let next = Actor::Voter(1);
    let other_voter = with_payload(&|b| {
        b.leaf = cast.leaf(next);
        b.credential = cast.address(next).to_vec().into();
        b.merkleProof = e.proof(cast.leaf(next));
    });
    assert_log_rejected(&h, &log, at, "a wrong signer", |entry| {
        entry.payload = other_voter.into()
    });

    // A voter outside the tree, with their own valid signature.
    let outsider = signed(
        &h,
        &board,
        Actor::Outsider,
        draft(cast, Actor::Outsider, Vec::new(), &stored.payload),
    );
    let outside = with_payload(&|b| {
        b.leaf = cast.leaf(Actor::Outsider);
        b.credential = outsider.credential.clone();
        b.merkleProof = Vec::new();
    });
    assert_log_rejected(&h, &log, at, "a leaf outside the tree", |entry| {
        entry.payload = outside.into();
        entry.submitter_signature = Some(outsider.signature.clone());
    });

    let at = first_of(&log, BoardEntryKind::BallotVerification);
    assert_log_rejected(&h, &log, at, "a signature on a verification", |entry| {
        entry.submitter_signature = Some(sig.clone())
    });
}

/// [DF-14] [DF-13] [TD-15] [SM-32] `verify_log` accepts a log with a tally, its attestations and
/// partials, and rejects a partial or attestation whose signature or signer is wrong, an attestation
/// by an unapproved verifier, and a submitter signature on the tally or on a partial verification.
#[sqlx::test(migrations = "db/migrations")]
async fn verify_log_checks_partials_and_attestations(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = attested(&h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(&h, &board, Actor::K1Authority, 0),
        "an authority",
    )
    .await;
    let k1 = cast.leaf(Actor::K1Authority);
    accepted(board.post_partial_verification(k1, true), "a finding").await;

    let log = board.log(0).await.unwrap();
    verify_log(&log, cast.f.operator.address()).unwrap();

    // An attestation.
    let at = first_of(&log, BoardEntryKind::TallyAttestation);
    let sig = log[at].submitter_signature.clone().unwrap();
    let a = Attestation::abi_decode(&log[at].payload).unwrap();
    assert_log_rejected(&h, &log, at, "attestation: no signature", |entry| {
        entry.submitter_signature = None
    });
    assert_log_rejected(&h, &log, at, "attestation: a changed signature", |entry| {
        entry.submitter_signature = Some(flip(&sig))
    });
    let by_other = h.sign_attestation(Actor::Verifier(2), &a);
    assert_log_rejected(&h, &log, at, "attestation: a wrong signer", |entry| {
        entry.submitter_signature = Some(by_other)
    });
    for (case, by) in [
        ("an unapproved verifier", Actor::Outsider),
        ("the operator", Actor::Operator),
    ] {
        let mut unapproved = a.clone();
        unapproved.verifier = cast.address(by);
        let own = h.sign_attestation(by, &unapproved);
        assert_log_rejected(&h, &log, at, case, |entry| {
            entry.payload = unapproved.abi_encode().into();
            entry.submitter_signature = Some(own);
        });
    }

    // Partials: Core's own has no signature, an authority's has its party's.
    let at = first_of(&log, BoardEntryKind::PartialDecryption);
    let core = PartialDecryption::abi_decode(&log[at].payload).unwrap();
    let on_core = h.sign_partial(Actor::Operator, &core);
    let Submitter::Party { signature: on_core } = on_core else {
        panic!("a signature");
    };
    assert_log_rejected(
        &h,
        &log,
        at,
        "partial: a signature on Core's own",
        |entry| entry.submitter_signature = Some(on_core),
    );
    let at = at + 1;
    let theirs = PartialDecryption::abi_decode(&log[at].payload).unwrap();
    let sig = log[at].submitter_signature.clone().unwrap();
    assert_log_rejected(&h, &log, at, "partial: no signature", |entry| {
        entry.submitter_signature = None
    });
    assert_log_rejected(&h, &log, at, "partial: a changed signature", |entry| {
        entry.submitter_signature = Some(flip(&sig))
    });
    let Submitter::Party {
        signature: by_other,
    } = h.sign_partial(Actor::P256Authority, &theirs)
    else {
        panic!("a signature");
    };
    assert_log_rejected(
        &h,
        &log,
        at,
        "partial: another party's signature",
        |entry| entry.submitter_signature = Some(by_other),
    );
    for (case, by, leaf) in [
        (
            "partial: a leaf outside the list",
            Actor::Outsider,
            B256::repeat_byte(0x55),
        ),
        (
            "partial: a voter's leaf",
            Actor::Voter(0),
            cast.leaf(Actor::Voter(0)),
        ),
    ] {
        let mut outside = theirs.clone();
        outside.leaf = leaf;
        let Submitter::Party { signature: own } = h.sign_partial(by, &outside) else {
            panic!("a signature");
        };
        assert_log_rejected(&h, &log, at, case, |entry| {
            entry.payload = outside.abi_encode().into();
            entry.submitter_signature = Some(own);
        });
    }

    // Operator-only kinds.
    let at_tally = first_of(&log, BoardEntryKind::CipherTally);
    assert_log_rejected(&h, &log, at_tally, "a signature on the tally", |entry| {
        entry.submitter_signature = Some(sig.clone())
    });
    let at_finding = log.len() - 1;
    let finding = Transition::abi_decode(&log[at_finding].payload).unwrap();
    assert_eq!(
        finding.action,
        u8::from(TransitionAction::PartialVerification)
    );
    assert_log_rejected(&h, &log, at_finding, "a signature on a finding", |entry| {
        entry.submitter_signature = Some(sig.clone())
    });
}

/// [DF-14] `verify_log` accepts the full log of an election through every kind, and rejects a result
/// attestation by an unapproved verifier and a submitter signature on the result.
#[sqlx::test(migrations = "db/migrations")]
async fn verify_log_accepts_a_full_election(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());

    let board = locked(&h, &e).await;
    let own = message(&board, 0, B256::ZERO, BROADCAST);
    accepted(
        board.post_dkg_message(own, Submitter::Operator),
        "Core's DKG",
    )
    .await;
    let theirs = message(&board, 0, cast.f.k1_party().leaf, BROADCAST);
    accepted(
        board.post_dkg_message(theirs.clone(), cast.f.by(board_suite::Who::K1, &theirs)),
        "an authority's DKG",
    )
    .await;
    board.publish_keys(keys()).await.unwrap();
    board.unlock().await.unwrap();

    h.set_time(&board, e.start()).await;
    let first = ballot(&h, &board, &e, Actor::Voter(0), 0);
    accepted(board.submit_ballot(first), "a ballot").await;
    let second = ballot(&h, &board, &e, Actor::Voter(1), 0);
    accepted(board.submit_ballot(second), "a ballot").await;
    let statuses = batch(&[
        (0, BallotStatus::Verified, 0),
        (1, BallotStatus::Rejected, REASON),
    ]);
    accepted(board.post_verification(statuses), "statuses").await;

    h.set_time(&board, e.end()).await;
    board.close().await.unwrap();
    h.set_time(&board, e.posted()).await;
    accepted(board.post_tally(tally(1)), "the tally").await;
    h.set_time(&board, e.opened()).await;
    for i in 0..2 {
        accepted(
            attest(&h, &board, i, AttestationSubject::Tally, tally_hash()),
            "attest",
        )
        .await;
    }
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(&h, &board, Actor::P256Authority, 0),
        "P-256",
    )
    .await;
    let p256 = cast.leaf(Actor::P256Authority);
    accepted(board.post_partial_verification(p256, true), "a finding").await;
    let result: Bytes = b"the result".into();
    for i in 0..2 {
        let hash = keccak256(&result);
        accepted(
            attest(&h, &board, i, AttestationSubject::Result, hash),
            "attest",
        )
        .await;
    }
    accepted(board.post_result(result), "the result").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Finished);

    let log = board.log(0).await.unwrap();
    verify_log(&log, cast.f.operator.address()).unwrap();
    for kind in [
        BoardEntryKind::Configuration,
        BoardEntryKind::Ballot,
        BoardEntryKind::BallotVerification,
        BoardEntryKind::DkgMessage,
        BoardEntryKind::CipherTally,
        BoardEntryKind::TallyAttestation,
        BoardEntryKind::PartialDecryption,
        BoardEntryKind::Result,
        BoardEntryKind::Transition,
    ] {
        assert!(!of_kind(&log, kind).is_empty(), "{kind:?}");
    }

    // The last attestation is of the result.
    let at = log.len() - 2;
    let last = Attestation::abi_decode(&log[at].payload).unwrap();
    assert_eq!(last.subject, u8::from(AttestationSubject::Result));
    let mut unapproved = last;
    unapproved.verifier = cast.address(Actor::Outsider);
    let own = h.sign_attestation(Actor::Outsider, &unapproved);
    assert_log_rejected(
        &h,
        &log,
        at,
        "a result attestation by an unapproved verifier",
        |entry| {
            entry.payload = unapproved.abi_encode().into();
            entry.submitter_signature = Some(own);
        },
    );
    let sig = log[at].submitter_signature.clone().unwrap();
    assert_log_rejected(
        &h,
        &log,
        log.len() - 1,
        "a signature on the result",
        |entry| entry.submitter_signature = Some(sig),
    );
}

/// [TD-05] [DF-05] The board commits to the actual counted set and serves inline tally data.
#[sqlx::test(migrations = "db/migrations")]
async fn tally_commits_to_the_counted_set_and_serves_inline_data(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    for strategy in [1, 2] {
        let mut e = Election::new(
            h.cast(),
            Rules {
                min_counted: 2,
                ..Rules::default()
            },
        );
        e.config.storageStrategy = strategy;
        let board = closed(&h, &e, 1).await;
        let mut valid = tally(1);
        valid.countedList.strategy = strategy;
        valid.cipherTally.strategy = strategy;
        let inflated = protocol::board::CipherTally {
            countedCount: 2,
            ..valid.clone()
        };
        let mut unrelated = valid.clone();
        unrelated.countedIndices = vec![1];
        let encoded = unrelated.countedIndices.abi_encode();
        unrelated.countedListHash = keccak256(&encoded);
        unrelated.countedList.hash = unrelated.countedListHash;
        let mut wrong_hash = valid.clone();
        wrong_hash.countedListHash = B256::ZERO;
        let mut wrong_bytes = valid.clone();
        wrong_bytes.cipherTallyBytes = Bytes::from_static(b"other bytes");
        for (case, posted) in [
            ("inflated count", inflated),
            ("unverified index", unrelated),
            ("inconsistent counted-list hash", wrong_hash),
            ("inconsistent cipher tally", wrong_bytes),
        ] {
            refused!(
                &h,
                &board,
                board.post_tally(posted),
                BoardError::InvalidPayload(_),
                case
            );
        }
        accepted(board.post_tally(valid.clone()), "one verified ballot").await;
        let served = board_suite::all_events(&board)
            .await
            .into_iter()
            .find_map(|event| match event {
                rayshomar_core::bulletin::BoardEvent::CipherTally(tally) => Some(tally),
                _ => None,
            })
            .expect("cipher tally event");
        assert_eq!(*served, valid);
        assert_eq!(served.countedIndices, [0]);
        assert!(
            served
                .countedList
                .matches(&served.countedIndices.abi_encode())
        );
        assert!(served.cipherTally.matches(&served.cipherTallyBytes));

        for verifier in 0..2 {
            accepted(
                attest(
                    &h,
                    &board,
                    verifier,
                    AttestationSubject::Tally,
                    tally_hash(),
                ),
                "quorum",
            )
            .await;
        }
        let mut core = partial(&board, B256::ZERO, 0);
        core.data.strategy = strategy;
        refused!(
            &h,
            &board,
            board.post_partial(core, Submitter::Operator),
            BoardError::WindowNotOpen,
            "one ballot is below the minimum"
        );
    }
}

/// BA-15 point 4 [BS-14]: cancellation ends at endTime even while the board is still Open.
#[sqlx::test(migrations = "db/migrations")]
async fn cancellation_respects_end_time_even_before_close(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let e = Election::new(h.cast(), Rules::default());
    let before = open(&h, &e).await;
    h.set_time(&before, e.end() - 1).await;
    accepted(before.cancel(), "before end_time").await;
    assert_eq!(before.phase().await.unwrap(), Phase::Cancelled);

    let board = open(&h, &e).await;
    for now in [e.end(), e.end() + 1] {
        h.set_time(&board, now).await;
        refused!(
            &h,
            &board,
            board.cancel(),
            BoardError::OutsideWindow,
            "voting ended"
        );
    }
    accepted(board.close(), "still closable").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Closed);
}

/// [DF-13] [DF-14] A correctly signed DKG entry for another board fails board-bound verification.
#[sqlx::test(migrations = "db/migrations")]
async fn board_bound_log_refuses_dkg_from_another_board(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = locked(&h, &e).await;
    let other = locked(&h, &e).await;
    let leaf = cast.f.k1_party().leaf;
    let valid = message(&board, 0, leaf, BROADCAST);
    accepted(
        board.post_dkg_message(valid.clone(), cast.f.by(board_suite::Who::K1, &valid)),
        "local DKG",
    )
    .await;
    let foreign = message(&other, 0, leaf, BROADCAST);
    let log = board.log(0).await.unwrap();
    let operator = cast.f.operator.address();
    protocol::board::verify_log_for_board(&log, operator, board.address()).unwrap();
    let at = first_of(&log, BoardEntryKind::DkgMessage);
    let changed = reseal(&h, &log, at, |entry| {
        entry.payload = foreign.abi_encode().into();
        entry.submitter_signature = Some(cast.f.sign(board_suite::Who::K1, &foreign));
    });
    assert_eq!(
        protocol::board::verify_log_for_board(&changed, operator, board.address()),
        Err(LogError::Payload { seq: log[at].seq })
    );
}

/// [DF-05] Signed inline partial bytes match the reference before a party slot is consumed.
#[sqlx::test(migrations = "db/migrations")]
async fn false_inline_partial_reference_is_refused_and_leaves_party_slot_free(pool: PgPool) {
    let h = DbHarness::new(pool.clone()).await;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = attested(&h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core's partial").await;
    let by = Actor::K1Authority;
    let valid = partial(&board, cast.leaf(by), 0);
    let mut wrong_hash = valid.clone();
    wrong_hash.data.hash = B256::ZERO;
    let mut wrong_size = valid.clone();
    wrong_size.data.size += 1;
    let count = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM partial_decryption WHERE attempt_id = $1",
        )
        .bind(uuid::Uuid::from_slice(&board.address().as_slice()[4..]).unwrap())
        .fetch_one(&pool)
    };
    let bad = [wrong_hash, wrong_size];
    for partial in &bad {
        let signed = h.sign_partial(by, partial);
        refused!(
            &h,
            &board,
            board.post_partial(partial.clone(), signed),
            BoardError::InvalidPayload(_),
            "wrong inline reference"
        );
        assert_eq!(count().await.unwrap(), 1);
    }

    accepted(
        board.post_partial(valid.clone(), h.sign_partial(by, &valid)),
        "corrected share",
    )
    .await;
    assert_eq!(count().await.unwrap(), 2);
    let log = board.log(0).await.unwrap();
    let at = log.len() - 1;
    for partial in bad {
        assert_log_rejected(&h, &log, at, "malformed partial in resealed log", |entry| {
            let Submitter::Party { signature } = h.sign_partial(by, &partial) else {
                unreachable!()
            };
            entry.payload = partial.abi_encode().into();
            entry.submitter_signature = Some(signature);
        });
    }
}

/// BA-11 [DF-05] [TD-12]: a storage election carries storage ballots and only its frozen
/// object placement is accepted for the tally and for a party's partial.
#[sqlx::test(migrations = "db/migrations")]
async fn frozen_storage_strategy_applies_to_ballots_tallies_and_partials(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let mut e = Election::new(h.cast(), Rules::default());
    e.config.storageStrategy = 2;
    let board = closed(&h, &e, 1).await;
    let log = board.log(0).await.unwrap();
    let stored = Ballot::abi_decode(&log[first_of(&log, BoardEntryKind::Ballot)].payload).unwrap();
    assert_eq!(stored.data.strategy, 2);
    assert!(stored.data.matches(&stored.payload));

    let mut storage_tally = tally(1);
    storage_tally.countedList.strategy = 2;
    storage_tally.cipherTally.strategy = 2;
    let mut wrong_tally = storage_tally.clone();
    wrong_tally.cipherTally.strategy = 1;
    refused!(
        &h,
        &board,
        board.post_tally(wrong_tally),
        BoardError::InvalidPayload(_),
        "wrong tally strategy"
    );
    accepted(board.post_tally(storage_tally), "storage tally").await;
    for verifier in 0..2 {
        accepted(
            attest(
                &h,
                &board,
                verifier,
                AttestationSubject::Tally,
                tally_hash(),
            ),
            "quorum",
        )
        .await;
    }

    let mut core = partial(&board, B256::ZERO, 0);
    core.data.strategy = 2;
    accepted(
        board.post_partial(core, Submitter::Operator),
        "storage Core partial",
    )
    .await;

    let by = Actor::K1Authority;
    let mut correct = partial(&board, h.cast().leaf(by), 0);
    correct.data.strategy = 2;
    let mut offchain = correct.clone();
    offchain.data.strategy = 3;
    offchain.data.uri = TEST_IPFS_URI.into();
    offchain.payload = Bytes::new();
    let submitter = h.sign_partial(by, &offchain);
    refused!(
        &h,
        &board,
        board.post_partial(offchain, submitter),
        BoardError::InvalidPayload(_),
        "off-chain partial on storage"
    );
    let submitter = h.sign_partial(by, &correct);
    accepted(
        board.post_partial(correct, submitter),
        "same party's storage partial",
    )
    .await;
}

/// [BS-19] [BS-24]: a late status cannot prevent the required verification timeout.
#[sqlx::test(migrations = "db/migrations")]
async fn verification_at_the_deadline_succeeds_but_late_verification_cannot_clear_timeout(
    pool: PgPool,
) {
    let h = DbHarness::new(pool).await;
    let e = Election::new(h.cast(), Rules::default());
    let batch = || batch(&[(0, BallotStatus::Verified, 0)]);
    for time in [e.verification_deadline(), e.verification_deadline() + 1] {
        let board = with_ballots(&h, &e, 1).await;
        h.set_time(&board, e.end()).await;
        accepted(board.close(), "close").await;
        h.set_time(&board, time).await;
        if time == e.verification_deadline() {
            accepted(
                board.post_verification(batch()),
                "verification at the deadline",
            )
            .await;
        } else {
            refused!(
                &h,
                &board,
                board.post_verification(batch()),
                BoardError::DeadlinePassed,
                "late verification of a pending ballot"
            );
            accepted(
                board.fail(rayshomar_core::bulletin::VERIFICATION_TIMEOUT.into()),
                "timeout remains available",
            )
            .await;
            assert_eq!(board.phase().await.unwrap(), Phase::Failed);
        }
    }
}

/// [TD-12] [DF-05]: a malformed IPFS reference leaves the signed partial slot available.
#[sqlx::test(migrations = "db/migrations")]
async fn offchain_partial_requires_a_cid(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let mut e = Election::new(h.cast(), Rules::default());
    e.config.storageStrategy = 3;
    let board = closed(&h, &e, 1).await;
    let mut posted = tally(1);
    posted.cipherTally.strategy = 3;
    posted.cipherTally.uri = TEST_IPFS_URI.into();
    posted.cipherTallyBytes = Bytes::new();
    accepted(board.post_tally(posted), "off-chain tally").await;
    for verifier in 0..2 {
        accepted(
            attest(
                &h,
                &board,
                verifier,
                AttestationSubject::Tally,
                tally_hash(),
            ),
            "quorum",
        )
        .await;
    }

    let offchain = |leaf| {
        let mut p = partial(&board, leaf, 0);
        p.data.strategy = 3;
        p.data.uri = TEST_IPFS_URI.into();
        p.payload = Bytes::new();
        p
    };
    accepted(
        board.post_partial(offchain(B256::ZERO), Submitter::Operator),
        "Core's off-chain share",
    )
    .await;
    let by = Actor::K1Authority;
    let mut correct = offchain(h.cast().leaf(by));
    // The same raw CIDv1 in Base32 and in Base45 with a colon in the authority.
    correct.data.uri = "ipfs://bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq".into();
    let invalid = [
        "ipfs://not-a-cid",
        "ipfs://RQ705D2VU58$9G4CRRKF-4QL7$:O9TS4J3W$3304PH8EOEEM6GTINAJ",
    ]
    .map(|uri| {
        let mut partial = correct.clone();
        partial.data.uri = uri.into();
        partial
    });
    for wrong in &invalid {
        refused!(
            &h,
            &board,
            board.post_partial(wrong.clone(), h.sign_partial(by, wrong)),
            BoardError::InvalidPayload(_),
            "malformed IPFS reference"
        );
    }
    accepted(
        board.post_partial(correct.clone(), h.sign_partial(by, &correct)),
        "corrected off-chain share",
    )
    .await;

    let log = board.log(0).await.unwrap();
    let at = log.len() - 1;
    let operator = h.cast().f.operator.address();
    protocol::board::verify_log_for_board(&log, operator, board.address()).unwrap();
    for wrong in &invalid {
        let resealed = reseal(&h, &log, at, |entry| {
            let Submitter::Party { signature } = h.sign_partial(by, wrong) else {
                unreachable!()
            };
            entry.payload = wrong.abi_encode().into();
            entry.submitter_signature = Some(signature);
        });
        assert_eq!(
            protocol::board::verify_log_for_board(&resealed, operator, board.address()),
            Err(LogError::Payload { seq: log[at].seq })
        );
    }
}

/// [DF-05] [DF-14]: an inline storage ballot carries no URI even if its bytes and signature match.
#[sqlx::test(migrations = "db/migrations")]
async fn log_refuses_a_uri_on_an_inline_storage_ballot(pool: PgPool) {
    let h = DbHarness::new(pool).await;
    let mut e = Election::new(h.cast(), Rules::default());
    e.config.storageStrategy = 2;
    let board = with_ballots(&h, &e, 1).await;
    let log = board.log(0).await.unwrap();
    let operator = h.cast().f.operator.address();
    protocol::board::verify_log_for_board(&log, operator, board.address()).unwrap();

    let at = first_of(&log, BoardEntryKind::Ballot);
    let mut ballot = Ballot::abi_decode(&log[at].payload).unwrap();
    ballot.data.uri = TEST_IPFS_URI.into();
    let resealed = reseal(&h, &log, at, |entry| {
        entry.payload = ballot.abi_encode().into();
    });
    assert_eq!(
        protocol::board::verify_log_for_board(&resealed, operator, board.address()),
        Err(LogError::Payload { seq: log[at].seq })
    );
}

/// [BS-15] [BS-16]: a refused re-vote can repair derived state without writing to the board.
#[sqlx::test(migrations = "db/migrations")]
async fn refused_revote_preserves_the_rebuilt_ballot_checkpoint(pool: PgPool) {
    let h = DbHarness::new(pool.clone()).await;
    let e = Election::new(h.cast(), Rules::default());
    let board = with_ballots(&h, &e, 1).await;
    let id = uuid::Uuid::from_slice(&board.address().as_slice()[4..]).unwrap();
    let last_ballot = board.log(0).await.unwrap().last().unwrap().seq as i64;
    let mirror = || {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT to_jsonb(ballot) FROM ballot WHERE attempt_id = $1 AND board_index = 0",
        )
        .bind(id)
        .fetch_one(&pool)
    };
    let before = mirror().await.unwrap();

    sqlx::query("DELETE FROM db_board_ballot_checkpoint WHERE attempt_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM db_board_ballot_state WHERE attempt_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();

    let revote = ballot(&h, &board, &e, Actor::Voter(0), 1);
    refused!(
        &h,
        &board,
        board.submit_ballot(revote),
        BoardError::RevotePolicy,
        "the prior ballot is pending"
    );
    assert_eq!(mirror().await.unwrap(), before);
    let checkpoint: i64 =
        sqlx::query_scalar("SELECT log_seq FROM db_board_ballot_checkpoint WHERE attempt_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(checkpoint, last_ballot);
}
