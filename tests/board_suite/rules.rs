//! The shared suite of #38's rules (`generic_*`): ballots, statuses, the decryption gate, the result
//! and `fail` ([ballot submission §2.2, §4](docs/protocols/ballot-submission.md),
//! [threshold decryption §3–4](docs/protocols/threshold-decryption.md), `contracts/Design.md`
//! §2.2–2.4). A [`BoardHarness`] gives each test its board, its time and the signatures, so no
//! test here computes a no-chain signature and #51 can implement the harness on Anvil.
//!
//! Each refusal is checked to leave phase and head unchanged. The tests are grouped as the tasks
//! that build them: ballots, statuses and `close` (#146); the tally, tally attestations and partials
//! (#147); the result and `fail` (#148). So a test uses no operation of a later group.
//!
//! Times are the [`Election`]'s; its windows differ from each other, so a test cannot pass on the
//! wrong one. Ballot bytes are opaque (no FHE and no proof check, #41). A ballot's index is its
//! position among the board's accepted ballots.

use std::future::Future;
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
use protocol::board::{
    Attestation, AttestationSubject, BallotStatus, BallotSubmission, BallotVerification,
    CipherTally, ElectionResult, Eligibility, PartialDecryption, TransitionAction,
};
use protocol::encoding::{
    BlobRef, CredentialKind, Deadlines, ElectionConfig, Party, VerifierPolicy, session_id,
};
use protocol::merkle::{MerkleTree, Role, leaf};
use rayshomar_core::bulletin::{
    BoardError, BoardEvent, BoardResult, BulletinBoard, Phase, Receipt, Submitter,
};
use rayshomar_core::secrets::OperatorSigner;

use super::{ALL, Fixture, all_events, assert_refused, blob, k1_signer, keys, p256_public};

/// Anvil's accounts 1 to 3, the voters.
pub const VOTER_KEYS: [(&str, &str); 3] = [
    (
        "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    ),
    (
        "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    ),
    (
        "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ),
];

/// Anvil's accounts 4 to 6, the verifiers.
pub const VERIFIER_KEYS: [(&str, &str); 3] = [
    (
        "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
        "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
    ),
    (
        "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
        "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
    ),
    (
        "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
        "0x976EA74026E726554dB657fA54763abd0C3a0aa9",
    ),
];

/// The `revotePolicy` code of `single` (`ElectionConfig.sol`, Proposed).
const SINGLE: u8 = 1;

/// A reason code of `rejected`, in the witness slot.
pub const REASON: u64 = 7;

/// The four failure reasons of `contracts/Design.md` §2.2.
const VERIFICATION_TIMEOUT: &str = "verification_timeout";
const ATTESTATION_TIMEOUT: &str = "attestation_timeout";
const THRESHOLD_NOT_REACHED: &str = "threshold_not_reached";
const INVALID_PARTIALS: &str = "invalid_partials";

/// A named actor of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// A voter of the tree, with a kind-2 credential.
    Voter(usize),
    /// A verifier of the approved set.
    Verifier(usize),
    /// The kind-1 authority.
    P256Authority,
    /// The kind-2 authority.
    K1Authority,
    /// A key listed as a kind-3 party in the elections that list one; the outsider's key.
    EoaAuthority,
    /// Core's operator key.
    Operator,
    /// A secp256k1 key that holds no role.
    Outsider,
}

/// Everyone's keys.
pub struct Cast {
    pub f: Fixture,
    pub voters: Vec<Arc<dyn OperatorSigner>>,
    pub verifiers: Vec<Arc<dyn OperatorSigner>>,
}

impl Cast {
    pub async fn new() -> Self {
        let mut voters = Vec::new();
        for (key, address) in VOTER_KEYS {
            let signer = k1_signer(key.to_owned()).await;
            assert_eq!(signer.address(), address.parse::<Address>().unwrap());
            voters.push(signer);
        }
        let mut verifiers = Vec::new();
        for (key, address) in VERIFIER_KEYS {
            let signer = k1_signer(key.to_owned()).await;
            assert_eq!(signer.address(), address.parse::<Address>().unwrap());
            verifiers.push(signer);
        }
        Self {
            f: Fixture::new().await,
            voters,
            verifiers,
        }
    }

    /// The secp256k1 key of `actor`; `None` for the P-256 authority.
    pub fn signer(&self, actor: Actor) -> Option<&Arc<dyn OperatorSigner>> {
        Some(match actor {
            Actor::Voter(i) => &self.voters[i],
            Actor::Verifier(i) => &self.verifiers[i],
            Actor::P256Authority => return None,
            Actor::K1Authority => &self.f.k1,
            Actor::EoaAuthority | Actor::Outsider => &self.f.k1_other,
            Actor::Operator => &self.f.operator,
        })
    }

    /// The address of `actor`'s secp256k1 key.
    pub fn address(&self, actor: Actor) -> Address {
        self.signer(actor).expect("a secp256k1 actor").address()
    }

    /// The kind and credential a ballot of `actor` names.
    pub fn credential(&self, actor: Actor) -> (CredentialKind, Bytes) {
        match actor {
            Actor::P256Authority => (CredentialKind::P256, p256_public(&self.f.p256).into()),
            Actor::EoaAuthority => (CredentialKind::Eoa, self.address(actor).to_vec().into()),
            _ => (
                CredentialKind::Secp256k1,
                self.address(actor).to_vec().into(),
            ),
        }
    }

    /// The role of `actor`'s leaf.
    fn role(&self, actor: Actor) -> Role {
        match actor {
            Actor::Voter(_) | Actor::Outsider => Role::Voter,
            _ => Role::Authority,
        }
    }

    /// The leaf of `actor`, weight 1 as [`Fixture`]'s parties have.
    pub fn leaf(&self, actor: Actor) -> B256 {
        let (kind, credential) = self.credential(actor);
        leaf(self.role(actor), kind, &credential, 1)
    }
}

/// What varies between the elections of the tests.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    pub t: u8,
    pub q: u16,
    pub min_counted: u32,
    pub cap: u16,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            t: 2,
            q: 2,
            min_counted: 1,
            cap: 3,
        }
    }
}

/// An election's configuration, party list and eligibility tree.
#[derive(Clone, Debug)]
pub struct Election {
    pub config: ElectionConfig,
    pub parties: Vec<Party>,
    pub t: u8,
    pub leaves: Vec<B256>,
    pub tree: MerkleTree,
    pub eligibility: Eligibility,
}

impl Election {
    /// An election under `rules`: the voters and both authorities in the tree.
    pub fn new(cast: &Cast, rules: Rules) -> Self {
        Self::with_leaves(cast, rules, &[])
    }

    /// As [`Election::new`], with `extra` leaves in the tree.
    pub fn with_leaves(cast: &Cast, rules: Rules, extra: &[B256]) -> Self {
        let mut leaves: Vec<B256> = (0..cast.voters.len())
            .map(|i| cast.leaf(Actor::Voter(i)))
            .collect();
        leaves.extend([
            cast.leaf(Actor::P256Authority),
            cast.leaf(Actor::K1Authority),
        ]);
        leaves.extend_from_slice(extra);
        let tree = MerkleTree::new(&leaves).unwrap();
        let config = ElectionConfig {
            revotePolicy: SINGLE,
            verifierPolicy: VerifierPolicy {
                verifiers: cast.verifiers.iter().map(|v| v.address()).collect(),
                q: rules.q,
                minCounted: rules.min_counted,
            },
            maxBallotsPerLeaf: rules.cap,
            deadlines: Deadlines {
                dkgRoundSecs: 600,
                verificationWindowSecs: 3_600,
                attestationWindowSecs: 7_200,
                decryptionWindowSecs: 10_800,
                resultWindowSecs: 14_400,
            },
            ..cast.f.config()
        };
        let eligibility = Eligibility {
            root: tree.root(),
            voterCount: (leaves.len() - 2) as u32,
            ..super::eligibility()
        };
        Self {
            config,
            parties: cast.f.parties(),
            t: rules.t,
            leaves,
            tree,
            eligibility,
        }
    }

    /// The Merkle proof of `leaf`, which must be in the tree.
    pub fn proof(&self, leaf: B256) -> Vec<B256> {
        let index = self.leaves.iter().position(|l| *l == leaf).unwrap();
        self.tree.proof(index)
    }

    pub fn start(&self) -> u64 {
        self.config.startTime
    }

    pub fn end(&self) -> u64 {
        self.config.endTime
    }

    pub fn verification_deadline(&self) -> u64 {
        self.end() + u64::from(self.config.deadlines.verificationWindowSecs)
    }

    /// When [`tallying`] posts the tally.
    pub fn posted(&self) -> u64 {
        self.end() + 10
    }

    pub fn attestation_deadline(&self) -> u64 {
        self.posted() + u64::from(self.config.deadlines.attestationWindowSecs)
    }

    /// When [`attested`] opens the window.
    pub fn opened(&self) -> u64 {
        self.posted() + 20
    }

    /// The decryption deadline of a window opened at [`Election::opened`].
    pub fn decryption_deadline(&self) -> u64 {
        self.opened() + u64::from(self.config.deadlines.decryptionWindowSecs)
    }

    /// The result deadline of a window opened at [`Election::opened`].
    pub fn result_deadline(&self) -> u64 {
        self.decryption_deadline() + u64::from(self.config.deadlines.resultWindowSecs)
    }
}

/// What the suite needs from a board under test.
pub trait BoardHarness {
    /// The board under test.
    type Board: BulletinBoard;

    /// Everyone's keys.
    fn cast(&self) -> &Cast;

    /// A fresh board for `election` in [`Phase::Uninitialized`], its time before the start time.
    async fn board(&self, election: &Election) -> Self::Board;

    /// Sets `board`'s time, Unix seconds; a test only moves it forward.
    async fn set_time(&self, board: &Self::Board, at: u64);

    /// What identifies the current end of `board`'s log.
    async fn head(&self, board: &Self::Board) -> B256;

    /// `by`'s signature over `ballot` on `board` (its `signature` field is ignored).
    fn sign_ballot(&self, board: &Self::Board, by: Actor, ballot: &BallotSubmission) -> Bytes;

    /// `by`'s signature over `attestation`.
    fn sign_attestation(&self, by: Actor, attestation: &Attestation) -> Bytes;

    /// `partial` submitted from outside with `by`'s signature.
    fn sign_partial(&self, by: Actor, partial: &PartialDecryption) -> Submitter;
}

// ---- assertions ----

/// Asserts that `call` is refused as `expected` and leaves `board`'s phase and head unchanged.
pub async fn assert_refusal<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    call: impl Future<Output = BoardResult<Receipt>>,
    expected: impl Fn(&BoardError) -> bool,
    case: &str,
) {
    let phase = board.phase().await.unwrap();
    let head = h.head(board).await;
    match call.await {
        Err(e) => assert!(expected(&e), "{case}: refused with {e:?}"),
        Ok(r) => panic!("{case}: accepted as {r:?}"),
    }
    assert_eq!(
        board.phase().await.unwrap(),
        phase,
        "{case}: the phase moved"
    );
    assert_eq!(h.head(board).await, head, "{case}: the log changed");
}

macro_rules! refused {
    ($h:expr, $board:expr, $call:expr, $error:pat, $case:expr) => {
        $crate::board_suite::rules::assert_refusal(
            $h,
            $board,
            $call,
            |e| matches!(e, $error),
            $case,
        )
        .await
    };
}
#[allow(unused_imports)] // only `board_rules_conformance` uses it from outside
pub(crate) use refused;

/// The call must be accepted.
pub async fn accepted(call: impl Future<Output = BoardResult<Receipt>>, case: &str) -> Receipt {
    call.await.unwrap_or_else(|e| panic!("{case}: {e:?}"))
}

// ---- building calls ----

/// `actor`'s ballot with the given Merkle proof, unsigned.
pub fn draft(cast: &Cast, actor: Actor, proof: Vec<B256>, bytes: &[u8]) -> BallotSubmission {
    let (kind, credential) = cast.credential(actor);
    BallotSubmission {
        role: cast.role(actor),
        kind,
        credential,
        weight: 1,
        proof,
        bytes: Bytes::copy_from_slice(bytes),
        signature: Bytes::new(),
    }
}

/// `ballot` with `by`'s signature.
pub fn signed<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    by: Actor,
    mut ballot: BallotSubmission,
) -> BallotSubmission {
    ballot.signature = h.sign_ballot(board, by, &ballot);
    ballot
}

/// `actor`'s valid ballot, number `n`.
pub fn ballot<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    e: &Election,
    actor: Actor,
    n: u8,
) -> BallotSubmission {
    let proof = e.proof(h.cast().leaf(actor));
    let bytes = format!("ballot {n} of {actor:?}");
    signed(
        h,
        board,
        actor,
        draft(h.cast(), actor, proof, bytes.as_bytes()),
    )
}

/// A batch of `(index, status, witness)`.
pub fn batch(entries: &[(u64, BallotStatus, u64)]) -> BallotVerification {
    BallotVerification {
        indices: entries.iter().map(|e| e.0).collect(),
        statuses: entries.iter().map(|e| e.1.into()).collect(),
        witnesses: entries.iter().map(|e| e.2).collect(),
    }
}

fn verify(index: u64) -> BallotVerification {
    batch(&[(index, BallotStatus::Verified, 0)])
}

fn reject(index: u64) -> BallotVerification {
    batch(&[(index, BallotStatus::Rejected, REASON)])
}

/// The cipher tally of `counted` ballots that the tests post.
pub fn tally(counted: u32) -> CipherTally {
    let counted_indices: Vec<u64> = (0..u64::from(counted)).collect();
    let encoded = counted_indices.abi_encode();
    let counted_list_hash = keccak256(&encoded);
    CipherTally {
        countedCount: counted,
        countedListHash: counted_list_hash,
        countedList: BlobRef {
            hash: counted_list_hash,
            size: encoded.len() as u64,
            ..blob(11)
        },
        cipherTally: blob(12),
        countedIndices: counted_indices,
        cipherTallyBytes: Bytes::from_static(&[12]),
    }
}

/// `tally_hash` of [`tally`].
pub fn tally_hash() -> B256 {
    blob(12).hash
}

/// `verifier`'s attestation of `hash` on `board`.
pub fn attestation(
    board: &impl BulletinBoard,
    verifier: Address,
    subject: AttestationSubject,
    hash: B256,
) -> Attestation {
    Attestation {
        sessionId: session_id(board.chain_id(), board.address()),
        subject: subject.into(),
        verifier,
        attestedHash: hash,
    }
}

/// The attestation by verifier `i` of `hash`, signed by them.
pub async fn attest<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    i: usize,
    subject: AttestationSubject,
    hash: B256,
) -> BoardResult<Receipt> {
    let by = Actor::Verifier(i);
    let a = attestation(board, h.cast().address(by), subject, hash);
    let signature = h.sign_attestation(by, &a);
    board.attest(a, signature).await
}

/// The partial `n` of the party with `leaf` on `board`.
pub fn partial(board: &impl BulletinBoard, leaf: B256, n: u8) -> PartialDecryption {
    let bytes = format!("partial {n} of {leaf}").into_bytes();
    PartialDecryption {
        sessionId: session_id(board.chain_id(), board.address()),
        leaf,
        data: BlobRef {
            strategy: 1,
            hash: keccak256(&bytes),
            size: bytes.len() as u64,
            uri: String::new(),
        },
        payload: bytes.into(),
    }
}

/// Core-API's own partial.
pub async fn core_partial(board: &impl BulletinBoard, n: u8) -> BoardResult<Receipt> {
    board
        .post_partial(partial(board, B256::ZERO, n), Submitter::Operator)
        .await
}

/// The partial of the authority `by`, signed by them.
pub async fn authority_partial<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    by: Actor,
    n: u8,
) -> BoardResult<Receipt> {
    let p = partial(board, h.cast().leaf(by), n);
    let submitter = h.sign_partial(by, &p);
    board.post_partial(p, submitter).await
}

// ---- boards in a phase ----

/// A board in `Locked`.
pub async fn locked<H: BoardHarness>(h: &H, e: &Election) -> H::Board {
    let board = h.board(e).await;
    board
        .initialize(
            e.config.clone(),
            e.parties.clone(),
            e.t,
            e.eligibility.clone(),
        )
        .await
        .unwrap();
    board
}

/// A board in `Open` at the start time.
pub async fn open<H: BoardHarness>(h: &H, e: &Election) -> H::Board {
    let board = locked(h, e).await;
    board.publish_keys(keys()).await.unwrap();
    board.unlock().await.unwrap();
    h.set_time(&board, e.start()).await;
    board
}

/// A board in `Open` with one pending ballot of each of the first `voters` voters, indices in
/// that order.
pub async fn with_ballots<H: BoardHarness>(h: &H, e: &Election, voters: usize) -> H::Board {
    let board = open(h, e).await;
    for i in 0..voters {
        let b = ballot(h, &board, e, Actor::Voter(i), 0);
        accepted(board.submit_ballot(b), "ballot").await;
    }
    board
}

/// A board in `Closed` at the end time, with `voters` verified ballots.
pub async fn closed<H: BoardHarness>(h: &H, e: &Election, voters: usize) -> H::Board {
    let board = with_ballots(h, e, voters).await;
    for i in 0..voters {
        accepted(board.post_verification(verify(i as u64)), "verify").await;
    }
    h.set_time(&board, e.end()).await;
    board.close().await.unwrap();
    board
}

/// A board in `Tallying`, its tally of `voters` counted ballots posted at [`Election::posted`].
pub async fn tallying<H: BoardHarness>(h: &H, e: &Election, voters: usize) -> H::Board {
    let board = closed(h, e, voters).await;
    h.set_time(&board, e.posted()).await;
    accepted(board.post_tally(tally(voters as u32)), "tally").await;
    board
}

/// A board in `Tallying` with *q* tally attestations at [`Election::opened`]: its window is open
/// if `voters` reaches `min_counted`.
pub async fn attested<H: BoardHarness>(h: &H, e: &Election, voters: usize) -> H::Board {
    let board = tallying(h, e, voters).await;
    h.set_time(&board, e.opened()).await;
    for i in 0..usize::from(e.config.verifierPolicy.q) {
        accepted(
            attest(h, &board, i, AttestationSubject::Tally, tally_hash()),
            "attest",
        )
        .await;
    }
    board
}

// ---- eligibility and party leaves ----

/// [BS-03] A ballot is refused with a bad proof, a wrong weight, a proof for another root and a
/// leaf outside the tree; the voter's valid ballot is then accepted.
pub async fn generic_eligibility<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = open(h, &e).await;
    let voter = Actor::Voter(0);
    let leaf0 = cast.leaf(voter);
    let good = e.proof(leaf0);

    let mut flipped = good.clone();
    flipped[0].0[0] ^= 1;
    let other_root = MerkleTree::new(&[leaf0, cast.leaf(Actor::Outsider)]).unwrap();
    assert_ne!(other_root.root(), e.eligibility.root);
    let mut heavy = draft(cast, voter, good.clone(), b"ballot");
    heavy.weight = 2;
    let outsider_tree = MerkleTree::new(&[cast.leaf(Actor::Outsider), leaf0]).unwrap();
    let cases: Vec<(&str, Actor, BallotSubmission)> = vec![
        ("no proof", voter, draft(cast, voter, Vec::new(), b"ballot")),
        (
            "another leaf's proof",
            voter,
            draft(cast, voter, e.proof(cast.leaf(Actor::Voter(1))), b"ballot"),
        ),
        (
            "a changed sibling",
            voter,
            draft(cast, voter, flipped, b"ballot"),
        ),
        ("a wrong weight", voter, heavy),
        (
            "a proof for another root",
            voter,
            draft(cast, voter, other_root.proof(0), b"ballot"),
        ),
        (
            "a leaf outside the tree, no proof",
            Actor::Outsider,
            draft(cast, Actor::Outsider, Vec::new(), b"ballot"),
        ),
        (
            "a leaf outside the tree, its own tree's proof",
            Actor::Outsider,
            draft(cast, Actor::Outsider, outsider_tree.proof(0), b"ballot"),
        ),
    ];
    for (case, by, draft) in cases {
        let b = signed(h, &board, by, draft);
        refused!(
            h,
            &board,
            board.submit_ballot(b),
            BoardError::NotEligible,
            case
        );
    }

    let b = ballot(h, &board, &e, voter, 0);
    accepted(board.submit_ballot(b), "the valid ballot").await;
}

/// [BS-13] [SM-35] A party-list leaf cannot vote: an authority with a valid proof and signature, a
/// leaf that is a voter's in the tree but listed as a party, and Core's zero leaf (Core has no leaf
/// in the tree, so its own credential is refused either way).
pub async fn generic_party_leaves_cannot_vote<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = open(h, &e).await;
    for by in [Actor::P256Authority, Actor::K1Authority] {
        let b = ballot(h, &board, &e, by, 0);
        let case = format!("{by:?}");
        refused!(
            h,
            &board,
            board.submit_ballot(b),
            BoardError::PartyLeaf,
            &case
        );
    }
    let core = signed(
        h,
        &board,
        Actor::Operator,
        draft(cast, Actor::Operator, Vec::new(), b"b"),
    );
    refused!(
        h,
        &board,
        board.submit_ballot(core),
        BoardError::NotEligible | BoardError::PartyLeaf,
        "Core's own credential"
    );

    let voter = Actor::Voter(2);
    let mut listed = e.clone();
    listed.parties[1].leaf = cast.leaf(voter);
    let board = open(h, &listed).await;
    let b = ballot(h, &board, &listed, voter, 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::PartyLeaf,
        "a voter's leaf in the party list"
    );
}

// ---- window, cap, re-vote, records ----

/// [BS-14] A ballot is refused before `initialize`, in `Locked`, before `startTime`, at and after
/// `endTime` even while still `Open`, and after `stop`, `close` and `cancel`; it is accepted at
/// `startTime` and at `endTime - 1`.
pub async fn generic_ballot_window<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let inside = e.start() + 1;

    let board = h.board(&e).await;
    h.set_time(&board, inside).await;
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::WrongPhase(Phase::Uninitialized),
        "before initialize"
    );

    let board = locked(h, &e).await;
    h.set_time(&board, inside).await;
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::WrongPhase(Phase::Locked),
        "in Locked"
    );

    // Not `open`, which sets the time to the start.
    let board = locked(h, &e).await;
    board.publish_keys(keys()).await.unwrap();
    board.unlock().await.unwrap();
    h.set_time(&board, e.start() - 1).await;
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::OutsideWindow,
        "before startTime"
    );
    h.set_time(&board, e.start()).await;
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    accepted(board.submit_ballot(b), "at startTime").await;
    h.set_time(&board, e.end() - 1).await;
    let b = ballot(h, &board, &e, Actor::Voter(1), 0);
    accepted(board.submit_ballot(b), "at endTime - 1").await;
    for (at, case) in [
        (e.end(), "at endTime, Open"),
        (e.end() + 1, "after endTime, Open"),
    ] {
        h.set_time(&board, at).await;
        let b = ballot(h, &board, &e, Actor::Voter(2), 0);
        refused!(
            h,
            &board,
            board.submit_ballot(b),
            BoardError::OutsideWindow,
            case
        );
    }
    assert_eq!(board.phase().await.unwrap(), Phase::Open);

    let board = open(h, &e).await;
    h.set_time(&board, inside).await;
    board.stop().await.unwrap();
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::WrongPhase(Phase::Closed),
        "after stop"
    );

    let board = open(h, &e).await;
    h.set_time(&board, e.end()).await;
    board.close().await.unwrap();
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::WrongPhase(Phase::Closed) | BoardError::OutsideWindow,
        "after close"
    );

    let board = open(h, &e).await;
    h.set_time(&board, inside).await;
    board.cancel().await.unwrap();
    let b = ballot(h, &board, &e, Actor::Voter(0), 0);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::WrongPhase(Phase::Cancelled),
        "after cancel"
    );
}

/// [BS-15] [BS-23] (BA-20) The submission after `maxBallotsPerLeaf` is refused, rejected ballots
/// included; other leaves are unaffected.
pub async fn generic_ballot_cap<H: BoardHarness>(h: &H) {
    let e = Election::new(
        h.cast(),
        Rules {
            cap: 3,
            ..Rules::default()
        },
    );
    let board = open(h, &e).await;
    let voter = Actor::Voter(0);
    for n in 0..3u8 {
        let b = ballot(h, &board, &e, voter, n);
        accepted(board.submit_ballot(b), "under the cap").await;
        accepted(board.post_verification(reject(u64::from(n))), "reject").await;
    }
    let b = ballot(h, &board, &e, voter, 3);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::CapReached,
        "after the cap, every ballot rejected"
    );

    let b = ballot(h, &board, &e, Actor::Voter(1), 0);
    accepted(board.submit_ballot(b), "another leaf").await;
}

/// [BS-16] (ballot submission §4) Under `single`, a second ballot is refused while the first is
/// pending and once it is verified; it is accepted once every earlier ballot is rejected; and
/// refused with one rejected and one pending.
pub async fn generic_revote_single<H: BoardHarness>(h: &H) {
    let e = Election::new(
        h.cast(),
        Rules {
            cap: 3,
            ..Rules::default()
        },
    );
    let board = open(h, &e).await;

    let voter = Actor::Voter(0);
    let first = ballot(h, &board, &e, voter, 0);
    accepted(board.submit_ballot(first), "the first ballot").await;
    let again = ballot(h, &board, &e, voter, 1);
    refused!(
        h,
        &board,
        board.submit_ballot(again.clone()),
        BoardError::RevotePolicy,
        "the first is pending"
    );
    accepted(board.post_verification(verify(0)), "verify").await;
    refused!(
        h,
        &board,
        board.submit_ballot(again),
        BoardError::RevotePolicy,
        "the first is verified"
    );

    let voter = Actor::Voter(1);
    let b = ballot(h, &board, &e, voter, 0);
    accepted(board.submit_ballot(b), "another leaf's first").await;
    accepted(board.post_verification(reject(1)), "reject").await;
    let b = ballot(h, &board, &e, voter, 1);
    accepted(board.submit_ballot(b), "every earlier ballot is rejected").await;
    let b = ballot(h, &board, &e, voter, 2);
    refused!(
        h,
        &board,
        board.submit_ballot(b),
        BoardError::RevotePolicy,
        "one rejected and one pending"
    );
}

/// (Contracts §2.1) Ballot indices are consecutive; each accepted call returns a receipt and yields
/// one event with its leaf, index and payload hash; a refused call yields none.
pub async fn generic_ballot_records<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = open(h, &e).await;
    let actors = [Actor::Voter(0), Actor::Voter(1), Actor::Voter(2)];
    let mut sent = Vec::new();
    let mut last_seq = None;
    for actor in actors {
        let b = ballot(h, &board, &e, actor, 0);
        let receipt = accepted(board.submit_ballot(b.clone()), "ballot").await;
        assert!(last_seq.is_none_or(|s| receipt.seq > s), "seq of {actor:?}");
        last_seq = Some(receipt.seq);
        sent.push((cast.leaf(actor), keccak256(&b.bytes)));
        // A refused call between accepted ones takes no index and no event.
        let again = ballot(h, &board, &e, actor, 1);
        refused!(
            h,
            &board,
            board.submit_ballot(again),
            BoardError::RevotePolicy,
            "repeat"
        );
    }

    let ballots: Vec<_> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::Ballot(b) => Some(b),
            _ => None,
        })
        .collect();
    assert_eq!(ballots.len(), sent.len());
    for (i, (b, (leaf, hash))) in ballots.iter().zip(&sent).enumerate() {
        assert_eq!(b.index, i as u64, "index of ballot {i}");
        assert_eq!(b.leaf, *leaf, "leaf of ballot {i}");
        assert_eq!(b.payloadHash, *hash, "payload hash of ballot {i}");
    }
}

// ---- statuses ----

/// [SM-36] `post_verification` is accepted in `Open` and `Closed`, and refused before `Open` and
/// after a cancel (`Tallying`: [`generic_post_tally`]).
pub async fn generic_status_phases<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());

    let board = h.board(&e).await;
    refused!(
        h,
        &board,
        board.post_verification(verify(0)),
        BoardError::WrongPhase(Phase::Uninitialized),
        "before initialize"
    );
    let board = locked(h, &e).await;
    refused!(
        h,
        &board,
        board.post_verification(verify(0)),
        BoardError::WrongPhase(Phase::Locked),
        "in Locked"
    );
    let board = with_ballots(h, &e, 2).await;
    accepted(board.post_verification(verify(0)), "in Open").await;
    board.stop().await.unwrap();
    accepted(board.post_verification(verify(1)), "in Closed").await;

    let board = with_ballots(h, &e, 1).await;
    board.cancel().await.unwrap();
    refused!(
        h,
        &board,
        board.post_verification(verify(0)),
        BoardError::WrongPhase(Phase::Cancelled),
        "after cancel"
    );
}

/// [SM-36] `verified` and `rejected` are set once and every change of a final status is refused,
/// in `Open` and in `Closed`; the reason of `rejected` is recorded.
pub async fn generic_final_statuses_never_change<H: BoardHarness>(h: &H) {
    use BallotStatus::{Rejected, Verified};
    let e = Election::new(h.cast(), Rules::default());
    let board = with_ballots(h, &e, 2).await;
    accepted(board.post_verification(verify(0)), "verify").await;
    accepted(board.post_verification(reject(1)), "reject").await;

    let changes = [
        (0, Verified, 0, "verified again"),
        (0, Rejected, REASON, "verified to rejected"),
        (1, Rejected, REASON, "rejected again"),
        (1, Verified, 0, "rejected to verified"),
    ];
    for (index, status, witness, case) in changes {
        refused!(
            h,
            &board,
            board.post_verification(batch(&[(index, status, witness)])),
            BoardError::FinalStatus,
            case
        );
    }
    board.stop().await.unwrap();
    for (index, status, witness, case) in changes {
        let case = format!("{case}, Closed");
        refused!(
            h,
            &board,
            board.post_verification(batch(&[(index, status, witness)])),
            BoardError::FinalStatus,
            &case
        );
    }

    let verifications: Vec<_> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::BallotVerification(v) => Some(v),
            _ => None,
        })
        .collect();
    assert_eq!(verifications, [verify(0), reject(1)]);
}

/// [SM-36] An unknown index, mismatched lengths and `pending` as a target are refused; one bad entry
/// refuses the whole batch, a repeat inside a batch included; `skipped` is refused under `single`.
pub async fn generic_status_batches<H: BoardHarness>(h: &H) {
    use BallotStatus::{Pending, Rejected, Skipped, Verified};
    let e = Election::new(h.cast(), Rules::default());
    let board = with_ballots(h, &e, 2).await;
    let good = (0, Verified, 0);

    refused!(
        h,
        &board,
        board.post_verification(batch(&[(2, Verified, 0)])),
        BoardError::UnknownBallot,
        "an unknown index"
    );
    let mut short = batch(&[good, (1, Verified, 0)]);
    short.statuses.pop();
    refused!(
        h,
        &board,
        board.post_verification(short),
        BoardError::InvalidPayload(_),
        "fewer statuses"
    );
    let mut short = batch(&[good, (1, Verified, 0)]);
    short.witnesses.pop();
    refused!(
        h,
        &board,
        board.post_verification(short),
        BoardError::InvalidPayload(_),
        "fewer witnesses"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[(0, Pending, 0)])),
        BoardError::InvalidPayload(_),
        "pending as a target"
    );
    let mut unknown_code = batch(&[good]);
    unknown_code.statuses[0] = 9;
    refused!(
        h,
        &board,
        board.post_verification(unknown_code),
        BoardError::InvalidPayload(_),
        "an unknown status code"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[(0, Skipped, 1)])),
        BoardError::InvalidPayload(_),
        "skipped under single"
    );

    // One bad entry after a good one: nothing of the batch is applied.
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good, (2, Verified, 0)])),
        BoardError::UnknownBallot,
        "good, then an unknown index"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good, (1, Pending, 0)])),
        BoardError::InvalidPayload(_),
        "good, then pending"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good, (1, Skipped, 0)])),
        BoardError::InvalidPayload(_),
        "good, then skipped"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good, (0, Verified, 0)])),
        BoardError::FinalStatus,
        "a repeat inside the batch"
    );
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good, (0, Rejected, REASON)])),
        BoardError::FinalStatus,
        "a change inside the batch"
    );

    // Neither ballot has a status yet, and a good batch sets both.
    accepted(
        board.post_verification(batch(&[(0, Rejected, REASON), (1, Verified, 0)])),
        "a good batch",
    )
    .await;
    refused!(
        h,
        &board,
        board.post_verification(batch(&[good])),
        BoardError::FinalStatus,
        "the batch set the status"
    );
}

// ---- close and stop ----

/// (Contracts §2.2) `close` is refused before `endTime` and accepted at or after it; `stop` has no
/// time condition.
pub async fn generic_close_and_stop_times<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());

    let board = open(h, &e).await;
    for (at, case) in [(e.start(), "at startTime"), (e.end() - 1, "at endTime - 1")] {
        h.set_time(&board, at).await;
        refused!(h, &board, board.close(), BoardError::OutsideWindow, case);
    }
    h.set_time(&board, e.end()).await;
    accepted(board.close(), "at endTime").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Closed);

    let board = open(h, &e).await;
    h.set_time(&board, e.end() + 1).await;
    accepted(board.close(), "after endTime").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Closed);

    for (at, case) in [
        (e.start() - 1, "stop before startTime"),
        (e.start() + 1, "stop in the window"),
        (e.end() + 1, "stop after endTime"),
    ] {
        let board = locked(h, &e).await;
        board.publish_keys(keys()).await.unwrap();
        board.unlock().await.unwrap();
        h.set_time(&board, at).await;
        accepted(board.stop(), case).await;
        assert_eq!(board.phase().await.unwrap(), Phase::Closed, "{case}");
    }
}

// ---- the cipher tally ----

/// (Contracts §2.2–2.3) `post_tally` is accepted only from `Closed`, once, and refused with any
/// pending ballot; it moves to `Tallying`, after which no status can be posted ([SM-36]).
pub async fn generic_post_tally<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());

    let board = locked(h, &e).await;
    refused!(
        h,
        &board,
        board.post_tally(tally(1)),
        BoardError::WrongPhase(Phase::Locked),
        "in Locked"
    );
    let board = open(h, &e).await;
    refused!(
        h,
        &board,
        board.post_tally(tally(1)),
        BoardError::WrongPhase(Phase::Open),
        "in Open"
    );

    let board = with_ballots(h, &e, 2).await;
    accepted(board.post_verification(verify(0)), "verify the first").await;
    board.stop().await.unwrap();
    refused!(
        h,
        &board,
        board.post_tally(tally(1)),
        BoardError::PendingBallots,
        "one ballot pending"
    );
    accepted(board.post_verification(reject(1)), "reject the second").await;
    accepted(board.post_tally(tally(1)), "none pending").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Tallying);

    refused!(
        h,
        &board,
        board.post_tally(tally(1)),
        BoardError::WrongPhase(Phase::Tallying),
        "a second tally"
    );
    refused!(
        h,
        &board,
        board.post_verification(verify(0)),
        BoardError::WrongPhase(Phase::Tallying),
        "a status after the tally"
    );

    let posted: Vec<_> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::CipherTally(t) => Some(*t),
            _ => None,
        })
        .collect();
    assert_eq!(posted, [tally(1)]);
}

// ---- attestations ----

/// Each way an attestation of `hash` by verifier 0, `subject`, must be refused on `board`, whose
/// phase and window allow an attestation: the sender checks ([TD-15]) and the signature checks
/// ([DF-13]).
async fn assert_attestation_checks<H: BoardHarness>(
    h: &H,
    board: &H::Board,
    subject: AttestationSubject,
    hash: B256,
) {
    let cast = h.cast();
    let by = |actor: Actor| attestation(board, cast.address(actor), subject, hash);

    for sender in [Actor::Outsider, Actor::Operator, Actor::K1Authority] {
        let a = by(sender);
        let signature = h.sign_attestation(sender, &a);
        let case = format!("from {sender:?}");
        refused!(
            h,
            board,
            board.attest(a, signature),
            BoardError::NotAVerifier,
            &case
        );
    }

    let verifier = Actor::Verifier(0);
    let a = by(verifier);
    let mut other_hash = a.clone();
    other_hash.attestedHash = keccak256(b"another hash");
    let mut other_session = a.clone();
    other_session.sessionId = session_id(board.chain_id(), Address::repeat_byte(0x77));
    let mut other_subject = a.clone();
    other_subject.subject = match subject {
        AttestationSubject::Tally => AttestationSubject::Result.into(),
        AttestationSubject::Result => AttestationSubject::Tally.into(),
    };
    let signatures = [
        (
            "another verifier's signature",
            h.sign_attestation(Actor::Verifier(1), &a),
        ),
        (
            "the operator's signature",
            h.sign_attestation(Actor::Operator, &a),
        ),
        (
            "signed over another hash",
            h.sign_attestation(verifier, &other_hash),
        ),
        (
            "signed over another session_id",
            h.sign_attestation(verifier, &other_session),
        ),
        (
            "signed over another subject",
            h.sign_attestation(verifier, &other_subject),
        ),
        ("no signature", Bytes::new()),
    ];
    for (case, signature) in signatures {
        refused!(
            h,
            board,
            board.attest(a.clone(), signature),
            BoardError::InvalidSignature,
            case
        );
    }

    let signature = h.sign_attestation(verifier, &other_session);
    refused!(
        h,
        board,
        board.attest(other_session, signature),
        BoardError::InvalidPayload(_),
        "another board's session_id"
    );
}

/// [TD-15] [DF-13] A tally attestation is accepted from an approved verifier and refused from a
/// non-verifier, the operator and an authority, with another key's signature, a signature over
/// another payload or `session_id`, and no signature; for a hash other than the posted tally's; a
/// second one by the same verifier is refused and counts once ([TD-04]).
pub async fn generic_tally_attestations<H: BoardHarness>(h: &H) {
    use AttestationSubject::Tally;
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = tallying(h, &e, 1).await;

    assert_attestation_checks(h, &board, Tally, tally_hash()).await;
    let other = attestation(
        &board,
        cast.address(Actor::Verifier(0)),
        Tally,
        keccak256(b"x"),
    );
    let signature = h.sign_attestation(Actor::Verifier(0), &other);
    refused!(
        h,
        &board,
        board.attest(other, signature),
        BoardError::NotThePostedTally,
        "another hash, validly signed"
    );

    accepted(attest(h, &board, 0, Tally, tally_hash()), "the verifier").await;
    refused!(
        h,
        &board,
        attest(h, &board, 0, Tally, tally_hash()),
        BoardError::Duplicate,
        "the same verifier again"
    );
    refused!(
        h,
        &board,
        core_partial(&board, 0),
        BoardError::WindowNotOpen,
        "the repeat counts once"
    );
    accepted(
        attest(h, &board, 1, Tally, tally_hash()),
        "a second verifier",
    )
    .await;

    let attestations = all_events(&board)
        .await
        .into_iter()
        .filter(|event| matches!(event, BoardEvent::Attestation(_)))
        .count();
    assert_eq!(attestations, 2);
}

/// [TD-15] A tally attestation is refused before `post_tally`, and after the attestation deadline;
/// at the deadline it is in time.
pub async fn generic_tally_attestation_times<H: BoardHarness>(h: &H) {
    use AttestationSubject::Tally;
    let e = Election::new(h.cast(), Rules::default());

    let board = closed(h, &e, 1).await;
    refused!(
        h,
        &board,
        attest(h, &board, 0, Tally, tally_hash()),
        BoardError::WrongPhase(Phase::Closed),
        "before post_tally"
    );

    let board = tallying(h, &e, 1).await;
    h.set_time(&board, e.attestation_deadline()).await;
    accepted(attest(h, &board, 0, Tally, tally_hash()), "at the deadline").await;
    h.set_time(&board, e.attestation_deadline() + 1).await;
    refused!(
        h,
        &board,
        attest(h, &board, 1, Tally, tally_hash()),
        BoardError::DeadlinePassed,
        "after the deadline"
    );
}

// ---- the decryption gate ----

/// [TD-04] A partial is refused until *q* distinct verifiers attested the posted hash: with none,
/// with *q* − 1, and with one verifier repeating; with *q* it is accepted.
pub async fn generic_gate_needs_q_attestations<H: BoardHarness>(h: &H) {
    use AttestationSubject::Tally;
    for q in [2u16, 3] {
        let e = Election::new(
            h.cast(),
            Rules {
                q,
                ..Rules::default()
            },
        );
        let board = tallying(h, &e, 1).await;
        let closed_gate = async |case: &str| {
            refused!(
                h,
                &board,
                core_partial(&board, 0),
                BoardError::WindowNotOpen,
                case
            );
            refused!(
                h,
                &board,
                authority_partial(h, &board, Actor::K1Authority, 0),
                BoardError::WindowNotOpen,
                case
            );
        };

        closed_gate("no attestation").await;
        for i in 0..usize::from(q) - 1 {
            accepted(attest(h, &board, i, Tally, tally_hash()), "attest").await;
            closed_gate(&format!("{} of {q}", i + 1)).await;
        }
        refused!(
            h,
            &board,
            attest(h, &board, 0, Tally, tally_hash()),
            BoardError::Duplicate,
            "a verifier repeating"
        );
        closed_gate("q - 1 and a repeat").await;

        accepted(
            attest(h, &board, usize::from(q) - 1, Tally, tally_hash()),
            "the q-th",
        )
        .await;
        accepted(core_partial(&board, 0), "with q attestations").await;
    }
}

/// [TD-05] With *q* attestations and a counted count below `min_counted` the window stays closed;
/// at exactly `min_counted` it opens.
pub async fn generic_gate_needs_min_counted<H: BoardHarness>(h: &H) {
    let e = Election::new(
        h.cast(),
        Rules {
            min_counted: 2,
            ..Rules::default()
        },
    );

    let board = attested(h, &e, 1).await;
    refused!(
        h,
        &board,
        core_partial(&board, 0),
        BoardError::WindowNotOpen,
        "one counted of two"
    );
    let third = attest(h, &board, 2, AttestationSubject::Tally, tally_hash());
    accepted(third, "more attestations").await;
    refused!(
        h,
        &board,
        core_partial(&board, 0),
        BoardError::WindowNotOpen,
        "more attestations change nothing"
    );

    let board = attested(h, &e, 2).await;
    accepted(core_partial(&board, 0), "exactly min_counted").await;
}

// ---- partials ----

/// [TD-11] [SM-21] An authority's partial is refused before Core-API's and accepted after it.
pub async fn generic_core_partial_first<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let board = attested(h, &e, 1).await;
    for by in [Actor::P256Authority, Actor::K1Authority] {
        let case = format!("{by:?} before Core-API");
        refused!(
            h,
            &board,
            authority_partial(h, &board, by, 0),
            BoardError::CorePartialFirst,
            &case
        );
    }
    accepted(core_partial(&board, 0), "Core-API").await;
    for by in [Actor::P256Authority, Actor::K1Authority] {
        accepted(authority_partial(h, &board, by, 0), "an authority, after").await;
    }
}

/// [TD-12] [SM-33] A second partial of any party, Core-API included, is refused, with the same
/// bytes or others. [TD-13] [SM-34] So the board holds one partial per party.
pub async fn generic_one_partial_per_party<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(h, &board, Actor::P256Authority, 0),
        "P-256",
    )
    .await;
    accepted(
        authority_partial(h, &board, Actor::K1Authority, 0),
        "secp256k1",
    )
    .await;

    for n in [0, 1] {
        refused!(
            h,
            &board,
            core_partial(&board, n),
            BoardError::Duplicate,
            "Core-API again"
        );
        for by in [Actor::P256Authority, Actor::K1Authority] {
            let case = format!("{by:?} again, bytes {n}");
            refused!(
                h,
                &board,
                authority_partial(h, &board, by, n),
                BoardError::Duplicate,
                &case
            );
        }
    }

    let leaves: Vec<B256> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::PartialDecryption(p) => Some(p.leaf),
            _ => None,
        })
        .collect();
    assert_eq!(
        leaves,
        [
            B256::ZERO,
            cast.leaf(Actor::P256Authority),
            cast.leaf(Actor::K1Authority)
        ]
    );
}

/// [SM-32] [DF-13] A partial is refused for a leaf outside the party list, a voter's leaf, Core's
/// leaf from outside and the operator naming an authority; with another party's or a non-party's
/// signature, a signature over another payload or `session_id`, and no signature.
pub async fn generic_partial_party_checks<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;

    let outsiders = [
        (
            "a leaf outside the list",
            Actor::Outsider,
            B256::repeat_byte(0x55),
        ),
        (
            "a voter's leaf",
            Actor::Voter(0),
            cast.leaf(Actor::Voter(0)),
        ),
        ("Core's leaf from outside", Actor::Operator, B256::ZERO),
    ];
    for (case, by, leaf) in outsiders {
        let p = partial(&board, leaf, 1);
        let submitter = h.sign_partial(by, &p);
        refused!(
            h,
            &board,
            board.post_partial(p, submitter),
            BoardError::NotAParty,
            case
        );
    }
    let p = partial(&board, cast.leaf(Actor::K1Authority), 1);
    refused!(
        h,
        &board,
        board.post_partial(p, Submitter::Operator),
        BoardError::NotAParty,
        "the operator naming an authority"
    );

    for (who, other) in [
        (Actor::P256Authority, Actor::K1Authority),
        (Actor::K1Authority, Actor::P256Authority),
    ] {
        let p = partial(&board, cast.leaf(who), 1);
        let mut other_bytes = p.clone();
        other_bytes.payload = b"other bytes".into();
        let mut other_session = p.clone();
        other_session.sessionId = session_id(board.chain_id(), Address::repeat_byte(0x77));
        let signed_over = [
            ("another party's signature", h.sign_partial(other, &p)),
            (
                "a non-party's signature",
                h.sign_partial(Actor::Outsider, &p),
            ),
            (
                "the operator's signature",
                h.sign_partial(Actor::Operator, &p),
            ),
            ("signed over other bytes", h.sign_partial(who, &other_bytes)),
            (
                "signed over another session_id",
                h.sign_partial(who, &other_session),
            ),
            (
                "no signature",
                Submitter::Party {
                    signature: Bytes::new(),
                },
            ),
        ];
        for (case, submitter) in signed_over {
            let case = format!("{who:?}: {case}");
            refused!(
                h,
                &board,
                board.post_partial(p.clone(), submitter),
                BoardError::InvalidSignature,
                &case
            );
        }
        let submitter = h.sign_partial(who, &other_session);
        refused!(
            h,
            &board,
            board.post_partial(other_session, submitter),
            BoardError::InvalidPayload(_),
            "another board's session_id"
        );
    }

    // A refusal took no party's turn.
    for by in [Actor::P256Authority, Actor::K1Authority] {
        accepted(authority_partial(h, &board, by, 1), "the party itself").await;
    }
}

/// [SM-32] [DF-21] A kind-3 party has no partial signature: its leaf, with its EIP-191 signature, is
/// refused.
pub async fn generic_kind_3_party_cannot_post_a_partial<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let mut e = Election::new(cast, Rules::default());
    let by = Actor::EoaAuthority;
    let (kind, credential) = cast.credential(by);
    e.parties[0] = Party {
        leaf: cast.leaf(by),
        kind: kind.into(),
        credential,
    };
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    refused!(
        h,
        &board,
        authority_partial(h, &board, by, 0),
        BoardError::InvalidSignature,
        "a kind-3 party"
    );
}

/// (BA-23) A partial is refused after the decryption deadline, which counts from the attestation
/// that opened the window; at the deadline it is in time.
pub async fn generic_partial_deadline<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let board = attested(h, &e, 1).await;
    h.set_time(&board, e.decryption_deadline()).await;
    accepted(core_partial(&board, 0), "Core-API, at the deadline").await;
    h.set_time(&board, e.decryption_deadline() + 1).await;
    refused!(
        h,
        &board,
        authority_partial(h, &board, Actor::K1Authority, 0),
        BoardError::DeadlinePassed,
        "an authority, after it"
    );
    let board = attested(h, &e, 1).await;
    h.set_time(&board, e.decryption_deadline() + 1).await;
    refused!(
        h,
        &board,
        core_partial(&board, 0),
        BoardError::DeadlinePassed,
        "Core-API, after it"
    );
}

/// [SM-32] The party list is the one the board was initialized with: an authority of the tree that
/// this election does not list is refused.
pub async fn generic_partial_party_list_is_the_boards<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let mut e = Election::new(cast, Rules::default());
    e.parties.remove(1);
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    refused!(
        h,
        &board,
        authority_partial(h, &board, Actor::K1Authority, 0),
        BoardError::NotAParty,
        "an authority this board does not list"
    );
}

// ---- partials counted by party, the result ----

/// [TD-13] [SM-34] Partials count by party, so repeats never reach *t*: past the decryption deadline
/// `threshold_not_reached` stays allowed with fewer than *t* parties however often they repeat, and
/// is refused with *t* parties.
pub async fn generic_partials_count_by_party<H: BoardHarness>(h: &H) {
    let by = Actor::P256Authority;
    let e = Election::new(
        h.cast(),
        Rules {
            t: 3,
            ..Rules::default()
        },
    );
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(authority_partial(h, &board, by, 0), "one authority").await;
    refused!(
        h,
        &board,
        core_partial(&board, 1),
        BoardError::Duplicate,
        "Core-API repeats"
    );
    refused!(
        h,
        &board,
        authority_partial(h, &board, by, 1),
        BoardError::Duplicate,
        "the authority repeats"
    );
    h.set_time(&board, e.decryption_deadline() + 1).await;
    accepted(
        board.fail(THRESHOLD_NOT_REACHED.into()),
        "two parties of three",
    )
    .await;
    assert_eq!(board.phase().await.unwrap(), Phase::Failed);

    let e = Election::new(
        h.cast(),
        Rules {
            t: 2,
            ..Rules::default()
        },
    );
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(authority_partial(h, &board, by, 0), "one authority").await;
    h.set_time(&board, e.decryption_deadline() + 1).await;
    refused!(
        h,
        &board,
        board.fail(THRESHOLD_NOT_REACHED.into()),
        BoardError::FailNotAllowed,
        "two parties of two"
    );
}

/// [SM-22] [TD-15] [DF-13] A result attestation is under the attestation rules, is not accepted
/// before the window opened, and is one per verifier.
pub async fn generic_result_attestations<H: BoardHarness>(h: &H) {
    use AttestationSubject::{Result as ResultSubject, Tally};
    let hash = keccak256(b"result");
    let e = Election::new(h.cast(), Rules::default());

    let board = tallying(h, &e, 1).await;
    refused!(
        h,
        &board,
        attest(h, &board, 0, ResultSubject, hash),
        BoardError::WindowNotOpen,
        "no attestation yet"
    );
    accepted(attest(h, &board, 0, Tally, tally_hash()), "q - 1").await;
    refused!(
        h,
        &board,
        attest(h, &board, 1, ResultSubject, hash),
        BoardError::WindowNotOpen,
        "q - 1 tally attestations"
    );

    let below = Election::new(
        h.cast(),
        Rules {
            min_counted: 2,
            ..Rules::default()
        },
    );
    let board = attested(h, &below, 1).await;
    refused!(
        h,
        &board,
        attest(h, &board, 0, ResultSubject, hash),
        BoardError::WindowNotOpen,
        "q tally attestations below min_counted"
    );

    let board = attested(h, &e, 1).await;
    assert_attestation_checks(h, &board, ResultSubject, hash).await;
    accepted(attest(h, &board, 0, ResultSubject, hash), "a verifier").await;
    refused!(
        h,
        &board,
        attest(h, &board, 0, ResultSubject, hash),
        BoardError::Duplicate,
        "the same hash again"
    );
    refused!(
        h,
        &board,
        attest(h, &board, 0, ResultSubject, keccak256(b"another result")),
        BoardError::Duplicate,
        "another hash, the same verifier"
    );
}

/// [SM-22] A result attestation is refused after the result deadline; at the deadline it is in
/// time.
pub async fn generic_result_attestation_deadline<H: BoardHarness>(h: &H) {
    use AttestationSubject::Result as ResultSubject;
    let hash = keccak256(b"result");
    let e = Election::new(h.cast(), Rules::default());
    let board = attested(h, &e, 1).await;
    h.set_time(&board, e.result_deadline()).await;
    accepted(attest(h, &board, 0, ResultSubject, hash), "at the deadline").await;
    h.set_time(&board, e.result_deadline() + 1).await;
    refused!(
        h,
        &board,
        attest(h, &board, 1, ResultSubject, hash),
        BoardError::DeadlinePassed,
        "after the deadline"
    );
}

/// [SM-22] `post_result` is refused below *q* distinct attestations of `keccak256(result)`, *q* − 1
/// of it plus another hash included, and for bytes of another hash; with *q* it moves to `Finished`
/// with no operator condition, and nothing is accepted after it.
pub async fn generic_post_result<H: BoardHarness>(h: &H) {
    use AttestationSubject::Result as ResultSubject;
    let result: Bytes = b"the result".into();
    let other: Bytes = b"another result".into();
    let e = Election::new(h.cast(), Rules::default());
    let board = attested(h, &e, 1).await;

    refused!(
        h,
        &board,
        board.post_result(result.clone()),
        BoardError::NotAttested,
        "no attestation"
    );
    accepted(
        attest(h, &board, 0, ResultSubject, keccak256(&result)),
        "first",
    )
    .await;
    refused!(
        h,
        &board,
        board.post_result(result.clone()),
        BoardError::NotAttested,
        "q - 1"
    );
    accepted(
        attest(h, &board, 1, ResultSubject, keccak256(&other)),
        "another hash",
    )
    .await;
    for bytes in [&result, &other] {
        refused!(
            h,
            &board,
            board.post_result(bytes.clone()),
            BoardError::NotAttested,
            "q - 1 of it plus another hash"
        );
    }
    accepted(
        attest(h, &board, 2, ResultSubject, keccak256(&result)),
        "the q-th",
    )
    .await;
    refused!(
        h,
        &board,
        board.post_result(other.clone()),
        BoardError::NotAttested,
        "bytes of the hash short of q"
    );
    refused!(
        h,
        &board,
        board.post_result(b"unattested".into()),
        BoardError::NotAttested,
        "bytes of another hash"
    );

    // No partial, no verification of one, no call by the operator but the post itself.
    accepted(board.post_result(result.clone()), "q attestations").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Finished);
    let posted: Vec<_> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::Result(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(
        posted,
        [ElectionResult {
            resultHash: keccak256(&result),
            result,
        }]
    );

    assert_refused(&board, &h.cast().f, Phase::Finished, &ALL).await;
}

// ---- fail ----

/// Asserts that `fail(reason)` is refused for each of `reasons`.
async fn fail_refused<H: BoardHarness>(h: &H, board: &H::Board, reasons: &[&str], case: &str) {
    for reason in reasons {
        let case = format!("{reason}: {case}");
        refused!(
            h,
            board,
            board.fail((*reason).into()),
            BoardError::FailNotAllowed,
            &case
        );
    }
}

/// Asserts that `fail(reason)` is accepted, moves to `Failed` and records the reason.
async fn fail_accepted(board: &impl BulletinBoard, reason: &str, case: &str) {
    accepted(board.fail(reason.into()), case).await;
    assert_eq!(board.phase().await.unwrap(), Phase::Failed, "{case}");
    match all_events(board).await.last() {
        Some(BoardEvent::Transition(t)) => {
            assert_eq!(t.action, u8::from(TransitionAction::Fail), "{case}");
            assert_eq!(t.reason, reason, "{case}");
        }
        other => panic!("{case}: last event {other:?}"),
    }
}

/// (Contracts §2.2, §2.4) An unknown reason is always refused, also when a real reason's condition
/// holds.
pub async fn generic_fail_unknown_reason<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let unknown = [
        "",
        "dkg_aborted",
        "VERIFICATION_TIMEOUT",
        "verification_timeout ",
    ];

    let board = with_ballots(h, &e, 1).await;
    board.stop().await.unwrap();
    h.set_time(&board, e.verification_deadline() + 1).await;
    fail_refused(
        h,
        &board,
        &unknown,
        "Closed, a pending ballot past the window",
    )
    .await;

    let board = tallying(h, &e, 1).await;
    h.set_time(&board, e.result_deadline() + 1).await;
    fail_refused(h, &board, &unknown, "Tallying, past every deadline").await;
}

/// [BS-24] (ADR-0067) `verification_timeout` is allowed from `Closed` with a pending ballot past
/// `endTime` + the verification window, not at that moment, and never with none pending or from
/// `Tallying`.
pub async fn generic_fail_verification_timeout<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let deadline = e.verification_deadline();

    let board = with_ballots(h, &e, 2).await;
    accepted(board.post_verification(verify(0)), "one of two").await;
    board.stop().await.unwrap();
    h.set_time(&board, deadline).await;
    fail_refused(h, &board, &[VERIFICATION_TIMEOUT], "at the deadline").await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(
        h,
        &board,
        &[ATTESTATION_TIMEOUT, THRESHOLD_NOT_REACHED, INVALID_PARTIALS],
        "from Closed",
    )
    .await;
    fail_accepted(&board, VERIFICATION_TIMEOUT, "a ballot pending past it").await;

    let board = closed(h, &e, 1).await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[VERIFICATION_TIMEOUT], "none pending").await;

    let board = open(h, &e).await;
    board.stop().await.unwrap();
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[VERIFICATION_TIMEOUT], "no ballot at all").await;

    let board = tallying(h, &e, 1).await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[VERIFICATION_TIMEOUT], "from Tallying").await;
}

/// (BA-16) `attestation_timeout` is allowed from `Tallying` with the window not open past
/// `post_tally` + the attestation window, not at that moment, which includes *q* attestations below
/// `min_counted` (**Proposed**: otherwise such an attempt hangs, against S12); it is refused once
/// the window is open.
pub async fn generic_fail_attestation_timeout<H: BoardHarness>(h: &H) {
    use AttestationSubject::Tally;
    let e = Election::new(h.cast(), Rules::default());
    let deadline = e.attestation_deadline();

    for attestations in [0, 1] {
        let board = tallying(h, &e, 1).await;
        for i in 0..attestations {
            accepted(attest(h, &board, i, Tally, tally_hash()), "below q").await;
        }
        h.set_time(&board, deadline).await;
        fail_refused(h, &board, &[ATTESTATION_TIMEOUT], "at the deadline").await;
        h.set_time(&board, deadline + 1).await;
        fail_refused(
            h,
            &board,
            &[
                VERIFICATION_TIMEOUT,
                THRESHOLD_NOT_REACHED,
                INVALID_PARTIALS,
            ],
            "the window never opened",
        )
        .await;
        fail_accepted(&board, ATTESTATION_TIMEOUT, "past the deadline").await;
    }

    let below = Election::new(
        h.cast(),
        Rules {
            min_counted: 2,
            ..Rules::default()
        },
    );
    let board = attested(h, &below, 1).await;
    h.set_time(&board, deadline).await;
    fail_refused(
        h,
        &board,
        &[ATTESTATION_TIMEOUT],
        "q below min_counted, at the deadline",
    )
    .await;
    h.set_time(&board, deadline + 1).await;
    fail_accepted(&board, ATTESTATION_TIMEOUT, "q below min_counted, past it").await;

    let board = attested(h, &e, 1).await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[ATTESTATION_TIMEOUT], "the window is open").await;

    let board = closed(h, &e, 1).await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[ATTESTATION_TIMEOUT], "from Closed").await;
}

/// [SM-23] `threshold_not_reached` is allowed with fewer than *t* parties' partials past the
/// decryption deadline, not at that moment, and refused with *t* or more.
pub async fn generic_fail_threshold_not_reached<H: BoardHarness>(h: &H) {
    let e = Election::new(h.cast(), Rules::default());
    let deadline = e.decryption_deadline();

    for partials in [false, true] {
        let board = attested(h, &e, 1).await;
        if partials {
            accepted(core_partial(&board, 0), "one party of two").await;
        }
        h.set_time(&board, deadline).await;
        fail_refused(h, &board, &[THRESHOLD_NOT_REACHED], "at the deadline").await;
        h.set_time(&board, deadline + 1).await;
        fail_refused(h, &board, &[INVALID_PARTIALS], "before the result deadline").await;
        fail_accepted(&board, THRESHOLD_NOT_REACHED, "past the deadline").await;
    }

    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(h, &board, Actor::K1Authority, 0),
        "t parties",
    )
    .await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[THRESHOLD_NOT_REACHED], "t parties").await;
}

/// [SM-23] (BA-23) `invalid_partials` is allowed with *t* or more partials and no result with *q*
/// attestations past the result deadline, not at that moment; it is refused with *q* attested on one
/// hash, and with fewer than *t* partials.
pub async fn generic_fail_invalid_partials<H: BoardHarness>(h: &H) {
    use AttestationSubject::Result as ResultSubject;
    let e = Election::new(h.cast(), Rules::default());
    let deadline = e.result_deadline();
    let (one, two) = (keccak256(b"one"), keccak256(b"two"));

    let with_t_partials = async || {
        let board = attested(h, &e, 1).await;
        accepted(core_partial(&board, 0), "Core-API").await;
        accepted(
            authority_partial(h, &board, Actor::K1Authority, 0),
            "t parties",
        )
        .await;
        board
    };

    // No result attestation.
    let board = with_t_partials().await;
    h.set_time(&board, deadline).await;
    fail_refused(h, &board, &[INVALID_PARTIALS], "at the deadline").await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[THRESHOLD_NOT_REACHED], "t parties").await;
    fail_accepted(&board, INVALID_PARTIALS, "past the deadline").await;

    // q attestations, split over two hashes.
    let board = with_t_partials().await;
    accepted(attest(h, &board, 0, ResultSubject, one), "one hash").await;
    accepted(attest(h, &board, 1, ResultSubject, two), "another hash").await;
    h.set_time(&board, deadline + 1).await;
    fail_accepted(&board, INVALID_PARTIALS, "q split over two hashes").await;

    // q attested on one hash, the result not posted yet: Core cannot turn it into a failure.
    let board = with_t_partials().await;
    accepted(attest(h, &board, 0, ResultSubject, one), "one hash").await;
    accepted(attest(h, &board, 1, ResultSubject, one), "the same hash").await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(
        h,
        &board,
        &[INVALID_PARTIALS, THRESHOLD_NOT_REACHED, ATTESTATION_TIMEOUT],
        "q on one hash",
    )
    .await;

    // Fewer than t partials: the failure is the threshold's, not this one.
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "one party of two").await;
    h.set_time(&board, deadline + 1).await;
    fail_refused(h, &board, &[INVALID_PARTIALS], "fewer than t").await;
    fail_accepted(&board, THRESHOLD_NOT_REACHED, "fewer than t").await;
}

/// (BA-23, review SEC-06) `post_partial_verification` marking partials invalid changes none of the
/// counts, so it can never open `fail`; it is recorded and the phase stays.
pub async fn generic_partial_verification_opens_no_fail<H: BoardHarness>(h: &H) {
    let cast = h.cast();
    let e = Election::new(cast, Rules::default());
    let k1 = cast.leaf(Actor::K1Authority);

    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(h, &board, Actor::K1Authority, 0),
        "t parties",
    )
    .await;
    accepted(board.post_partial_verification(k1, false), "marked invalid").await;
    accepted(
        board.post_partial_verification(B256::ZERO, false),
        "marked invalid",
    )
    .await;
    assert_eq!(board.phase().await.unwrap(), Phase::Tallying);

    // Still t parties past the decryption deadline, and no earlier result failure.
    h.set_time(&board, e.decryption_deadline() + 1).await;
    fail_refused(h, &board, &[THRESHOLD_NOT_REACHED], "t marked invalid").await;
    fail_refused(h, &board, &[INVALID_PARTIALS], "before the result deadline").await;
    h.set_time(&board, e.result_deadline()).await;
    fail_refused(
        h,
        &board,
        &[THRESHOLD_NOT_REACHED, INVALID_PARTIALS],
        "at the deadline",
    )
    .await;

    let actions: Vec<u8> = all_events(&board)
        .await
        .into_iter()
        .filter_map(|event| match event {
            BoardEvent::Transition(t) => Some(t.action),
            _ => None,
        })
        .filter(|a| *a == u8::from(TransitionAction::PartialVerification))
        .collect();
    assert_eq!(actions.len(), 2, "both findings are recorded");

    // An attested result still finishes the attempt.
    use AttestationSubject::Result as ResultSubject;
    let result: Bytes = b"the result".into();
    let board = attested(h, &e, 1).await;
    accepted(core_partial(&board, 0), "Core-API").await;
    accepted(
        authority_partial(h, &board, Actor::K1Authority, 0),
        "t parties",
    )
    .await;
    accepted(board.post_partial_verification(k1, false), "marked invalid").await;
    accepted(
        attest(h, &board, 0, ResultSubject, keccak256(&result)),
        "q - 1",
    )
    .await;
    accepted(attest(h, &board, 1, ResultSubject, keccak256(&result)), "q").await;
    accepted(board.post_result(result), "the attested result").await;
    assert_eq!(board.phase().await.unwrap(), Phase::Finished);
}
