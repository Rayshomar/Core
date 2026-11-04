//! The shared board suite (`src/Design.md` §7): behavior tests written against `impl BulletinBoard`,
//! so `DbBoard` (`tests/board_conformance.rs`, `tests/board_rules_conformance.rs`) and `EvmBoard`
//! (#51) run the same ones. This module holds #132's fixture and tests: the phase guards and the
//! event stream; [`rules`] holds the harness and the tests of #38's rules.
//!
//! Keys come from Foundry, never from the code under test: Anvil's key 0 is the operator, and the
//! parties use the keys of `test-vectors/signatures.json`.
#![allow(dead_code)] // every test crate uses a different subset

pub mod rules;

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, hex, keccak256};
use alloy_sol_types::SolValue;
use futures_util::StreamExt;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256Key};
use protocol::board::{
    Attestation, AttestationSubject, BROADCAST, BallotStatus, BallotSubmission, BallotVerification,
    CipherTally, DkgMessage, Eligibility, PartialDecryption, PublishedKeys, Transition,
    TransitionAction,
};
use protocol::encoding::{BlobRef, CredentialKind, ElectionConfig, Party, session_id};
use protocol::merkle::{Role, leaf};
use protocol::signature::{recover, verify_p256};
use rayshomar_core::bulletin::{
    BoardError, BoardEvent, BulletinBoard, Cursor, Phase, Receipt, Submitter,
};
use rayshomar_core::secrets::{DevBackend, OperatorSigner, SecretBackend};

pub const VECTORS: &str = include_str!("../../test-vectors/signatures.json");

/// Anvil's (and Hardhat's) account 0: Core's operator.
pub const ANVIL_KEY_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
pub const ANVIL_ADDRESS_0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

/// How long a stream must stay quiet to count as having no further event.
pub const QUIET: Duration = Duration::from_millis(300);
/// How long the next expected event may take.
pub const NEXT: Duration = Duration::from_secs(10);

// ---- keys and parties ----

pub fn vector_key(name: &str) -> String {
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
pub async fn k1_signer(key: String) -> Arc<dyn OperatorSigner> {
    DevBackend::from_lookup(move |name| (name == "KEY").then(|| key.clone()))
        .signer(&"env:KEY".parse().unwrap())
        .await
        .unwrap()
}

pub fn p256_key(name: &str) -> P256Key {
    P256Key::from_slice(&hex::decode(vector_key(name)).unwrap()).unwrap()
}

/// `x‖y` of a P-256 key, its kind-1 credential.
pub fn p256_public(key: &P256Key) -> Vec<u8> {
    key.verifying_key().to_encoded_point(false).as_bytes()[1..].to_vec()
}

/// Who signs a DKG message in a test.
#[derive(Clone, Copy, Debug)]
pub enum Who {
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

pub struct Fixture {
    pub operator: Arc<dyn OperatorSigner>,
    pub p256: P256Key,
    pub p256_other: P256Key,
    pub k1: Arc<dyn OperatorSigner>,
    pub k1_other: Arc<dyn OperatorSigner>,
}

impl Fixture {
    pub async fn new() -> Self {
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

    pub fn p256_party(&self) -> Party {
        let xy = p256_public(&self.p256);
        Party {
            leaf: leaf(Role::Authority, CredentialKind::P256, &xy, 1),
            kind: CredentialKind::P256.into(),
            credential: xy.into(),
        }
    }

    pub fn k1_party(&self) -> Party {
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

    pub fn core_party(&self) -> Party {
        Party {
            leaf: B256::ZERO,
            kind: CredentialKind::Secp256k1.into(),
            credential: self.operator.address().to_vec().into(),
        }
    }

    /// Both authorities, then Core-API as party *n*.
    pub fn parties(&self) -> Vec<Party> {
        vec![self.p256_party(), self.k1_party(), self.core_party()]
    }

    /// A voter's leaf: the outsider secp256k1 key registered as a voter.
    pub fn voter_leaf(&self) -> B256 {
        leaf(
            Role::Voter,
            CredentialKind::Secp256k1,
            self.k1_other.address().as_slice(),
            1,
        )
    }

    pub fn config(&self) -> ElectionConfig {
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
    pub fn sign(&self, who: Who, message: &DkgMessage) -> Bytes {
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
    pub fn by(&self, who: Who, message: &DkgMessage) -> Submitter {
        Submitter::Party {
            signature: self.sign(who, message),
        }
    }
}

pub fn blob(n: u8) -> BlobRef {
    BlobRef {
        strategy: 1,
        hash: keccak256([n]),
        size: 1,
        uri: String::new(),
    }
}

pub fn eligibility() -> Eligibility {
    Eligibility {
        root: B256::repeat_byte(1),
        leafList: blob(1),
        registrationStats: blob(2),
        voterCount: 1,
        authorityCount: 2,
    }
}

pub fn keys() -> PublishedKeys {
    PublishedKeys {
        ek: blob(3),
        evk: blob(4),
        crs: blob(5),
        vks: vec![blob(6), blob(7), blob(8)],
        transcriptHash: B256::repeat_byte(9),
    }
}

/// A DKG message of `board` in `round` from `leaf` to `to`, with its bytes inline.
pub fn message(board: &impl BulletinBoard, round: u16, leaf: B256, to: u16) -> DkgMessage {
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

pub async fn initialize(board: &impl BulletinBoard, f: &Fixture) -> Receipt {
    board
        .initialize(f.config(), f.parties(), 2, eligibility())
        .await
        .unwrap()
}

// ---- generic: phase guards (contracts/Design.md §2.2–2.3) ----

/// A board operation, called with valid arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Initialize,
    DkgMessage,
    PublishKeys,
    Unlock,
    Stop,
    Close,
    Cancel,
    Abort,
    Fail,
    SubmitBallot,
    PostVerification,
    PostTally,
    Attest,
    PostPartial,
    PostPartialVerification,
    PostResult,
}

pub const ALL: [Op; 16] = [
    Op::Initialize,
    Op::DkgMessage,
    Op::PublishKeys,
    Op::Unlock,
    Op::Stop,
    Op::Close,
    Op::Cancel,
    Op::Abort,
    Op::Fail,
    Op::SubmitBallot,
    Op::PostVerification,
    Op::PostTally,
    Op::Attest,
    Op::PostPartial,
    Op::PostPartialVerification,
    Op::PostResult,
];

pub async fn call(board: &impl BulletinBoard, f: &Fixture, op: Op) -> Result<Receipt, BoardError> {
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
        // These are only ever refused for their phase here, so the fields need not pass the
        // operation's other rules; `rules` tests those.
        Op::SubmitBallot => {
            let ballot = BallotSubmission {
                role: Role::Voter,
                kind: CredentialKind::Secp256k1,
                credential: f.k1_other.address().to_vec().into(),
                weight: 1,
                proof: Vec::new(),
                bytes: b"ballot".into(),
                signature: Bytes::new(),
            };
            board.submit_ballot(ballot).await
        }
        Op::PostVerification => {
            let batch = BallotVerification {
                indices: vec![0],
                statuses: vec![BallotStatus::Verified.into()],
                witnesses: vec![0],
            };
            board.post_verification(batch).await
        }
        Op::PostTally => {
            let tally = CipherTally {
                countedCount: 1,
                countedListHash: keccak256(b"counted"),
                countedList: blob(11),
                cipherTally: blob(12),
            };
            board.post_tally(tally).await
        }
        Op::Attest => {
            let attestation = Attestation {
                sessionId: session_id(board.chain_id(), board.address()),
                subject: AttestationSubject::Tally.into(),
                verifier: f.k1_other.address(),
                attestedHash: blob(12).hash,
            };
            board.attest(attestation, Bytes::new()).await
        }
        Op::PostPartial => {
            let partial = PartialDecryption {
                sessionId: session_id(board.chain_id(), board.address()),
                leaf: B256::ZERO,
                data: blob(13),
                payload: Bytes::new(),
            };
            board.post_partial(partial, Submitter::Operator).await
        }
        Op::PostPartialVerification => board.post_partial_verification(B256::ZERO, true).await,
        Op::PostResult => board.post_result(b"result".into()).await,
    }
}

/// Asserts that each of `ops` is refused for the phase `phase` and leaves it unchanged.
pub async fn assert_refused(board: &impl BulletinBoard, f: &Fixture, phase: Phase, ops: &[Op]) {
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
pub async fn assert_moves(board: &impl BulletinBoard, f: &Fixture, op: Op, phase: Phase) {
    call(board, f, op)
        .await
        .unwrap_or_else(|e| panic!("{op:?}: {e:?}"));
    assert_eq!(board.phase().await.unwrap(), phase, "after {op:?}");
}

/// Every event `board` streams from the start, until the stream stays quiet.
pub async fn all_events(board: &impl BulletinBoard) -> Vec<BoardEvent> {
    let mut stream = board.events(None);
    let mut events = Vec::new();
    while let Ok(Some(item)) = tokio::time::timeout(QUIET, stream.next()).await {
        events.push(item.unwrap().1);
    }
    events
}

pub fn ops_except(allowed: &[Op]) -> Vec<Op> {
    ALL.into_iter().filter(|op| !allowed.contains(op)).collect()
}

/// The phase guards through `Locked`, `Open` and `Closed` (contracts/Design.md §2.2–2.3):
/// `initialize` once; DKG messages, `publish_keys` and `abort` only while `Locked`; `unlock` only
/// after `publish_keys`; `stop` and `close` only while `Open`; `fail` refused before `Closed`. A
/// refused call appends nothing: the board yields one event per accepted call.
pub async fn generic_phase_guards_forward<B: BulletinBoard>(
    f: &Fixture,
    make: impl AsyncFn() -> B,
    set_time: impl AsyncFn(&B, u64),
) {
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
            &ops_except(&[
                Op::Stop,
                Op::Close,
                Op::Cancel,
                Op::SubmitBallot,
                Op::PostVerification,
            ]),
        )
        .await;
        if closing == Op::Close {
            set_time(&board, f.config().endTime).await;
        }
        assert_moves(&board, f, closing, Phase::Closed).await;

        assert_refused(
            &board,
            f,
            Phase::Closed,
            &ops_except(&[Op::Fail, Op::PostVerification, Op::PostTally]),
        )
        .await;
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
pub async fn generic_phase_guards_terminal<B: BulletinBoard>(
    f: &Fixture,
    make: impl AsyncFn() -> B,
) {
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

// ---- generic: events ----

/// Reads the next `n` events of `stream`, each within [`NEXT`].
pub async fn take<S>(stream: &mut S, n: usize) -> Vec<(Cursor, BoardEvent)>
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
pub async fn assert_quiet<S>(stream: &mut S, case: &str)
where
    S: futures_util::Stream<Item = Result<(Cursor, BoardEvent), BoardError>> + Unpin,
{
    if let Ok(Some(item)) = tokio::time::timeout(QUIET, stream.next()).await {
        panic!("{case}: unexpected event {item:?}");
    }
}

/// Each append yields its event once, in order, with its content; a stream resumed from a cursor
/// continues after that event without loss or repeat, also for events appended later.
pub async fn generic_events_resume<B: BulletinBoard>(f: &Fixture, make: impl AsyncFn() -> B) {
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
