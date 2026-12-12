//! The bulletin-board abstraction (`src/Design.md` §7, BA-10): the BBSC's logical operations and a
//! stream of its events, implemented by `EvmBoard` (#51) and by [`DbBoard`] in no-chain mode.
//!
//! One board is one election attempt, as one BBSC is. The trait has no SQL or `seq` arithmetic, so
//! the shared conformance suite in `tests/board_suite/` can run against either implementation.
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35):
//! - The payloads are the structs of [`protocol::board`]; [`BoardEvent`] has one variant per entry
//!   kind, `publishKeys` and `postPartialVerification` included as transitions.
//! - Every append returns a [`Receipt`]: `seq`, `entry_hash`, the log's `head_hash` when it was
//!   issued, and the operator's EIP-191 signature over `entry_hash`, which covers `seq` and the
//!   whole log before it. On the no-chain board it is the entry's own signature.
//! - [`BulletinBoard::events`] streams every event from the start, or after a [`Cursor`] it
//!   returned before, and then waits for new ones; a cursor is opaque bytes the caller may store.
//! - A refused call appends nothing and returns a [`BoardError`] other than `Internal`.
//! - A ballot's index is consecutive from 0. One verifier has one attestation per subject. A
//!   deadline is compared as the scheduler does: an action at the deadline is in time, and `fail`
//!   is allowed only after it (`now > deadline`). The decryption deadline counts from the entry
//!   that opened the window, and the result deadline from the decryption deadline.

pub mod db;

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, U256};
use futures_util::stream::BoxStream;
use protocol::board::{
    Attestation, Ballot, BallotSubmission, BallotVerification, CipherTally, Configuration,
    DkgMessage, ElectionResult, Eligibility, PartialDecryption, PublishedKeys, Transition,
};
use protocol::encoding::{BlobRef, ElectionConfig, Party};

use crate::error::ApiError;
use crate::secrets::BoxFuture;

pub use db::{DbBoard, LogPage};
pub(crate) use db::{RoundState, RoundWindow};

/// A board's result type.
pub type BoardResult<T> = Result<T, BoardError>;

/// A ballot is pending past the verification deadline ([BS-19], [BS-24], ADR-0067).
pub const VERIFICATION_TIMEOUT: &str = "verification_timeout";
/// The decryption window has not opened by the tally attestation deadline (BA-16).
pub const ATTESTATION_TIMEOUT: &str = "attestation_timeout";
/// Fewer than *t* parties posted partials by the decryption deadline ([SM-23], BA-23).
pub const THRESHOLD_NOT_REACHED: &str = "threshold_not_reached";
/// At least *t* parties posted partials, but no result reached *q* attestations by its
/// deadline ([SM-23], BA-23, ADR-0067).
pub const INVALID_PARTIALS: &str = "invalid_partials";

/// The bulletin board of one election attempt: a BBSC, or the no-chain board.
///
/// The phase guards are those of `contracts/Design.md` §2.2–2.3: `initialize` once; DKG messages,
/// `publish_keys` and `abort` only while `Locked`; `unlock` only after `publish_keys`; `stop` and
/// `close` only while `Open`; `cancel` only while `Locked` or `Open`; nothing after a terminal
/// transition.
pub trait BulletinBoard: Send + Sync + fmt::Debug {
    /// The chain ID: `0` in no-chain mode (data formats §5).
    fn chain_id(&self) -> U256;

    /// The BBSC address, or the no-chain board ID (data formats §5).
    fn address(&self) -> Address;

    /// The current phase; [`Phase::Uninitialized`] before `initialize`.
    fn phase(&self) -> BoxFuture<'_, BoardResult<Phase>>;

    /// Records the configuration, the party list (Core-API last), *t* and the eligibility group;
    /// the phase becomes `Locked`. The no-chain board marks its configuration entry as a test
    /// election ([DF-15]).
    fn initialize(
        &self,
        config: ElectionConfig,
        parties: Vec<Party>,
        t: u8,
        eligibility: Eligibility,
    ) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Appends a DKG message ([SM-32], [DF-13]): Core's own (leaf zero) as [`Submitter::Operator`],
    /// an authority's with its SSK signature over `keccak256(payload)` by the party-list leaf it
    /// names, for this attempt's `session_id`. A second message with the same `(round, leaf, to)`
    /// is refused with [`BoardError::Duplicate`] ([DF-22]).
    fn post_dkg_message(
        &self,
        message: DkgMessage,
        submitter: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Records the key references and the transcript hash (`publishKeys`).
    /// Managed no-chain boards require coordinator finalization ([KG-13]).
    fn publish_keys(&self, keys: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked → Open`, once the keys are published.
    /// Managed no-chain boards require the coordinator's durable share and key checks
    /// ([KG-13], [DF-06], [SM-06]).
    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Open → Closed` on the operator's request.
    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Open → Closed` at or after the end time.
    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked` or `Open → Cancelled` before the end time (BA-15 point 4).
    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked → Failed`: the DKG cannot complete; records the reason and the blame output.
    fn abort(&self, reason: String, blame: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Closed` or `Tallying → Failed` once the reason's deadline has passed and its condition
    /// holds ([BS-24], [SM-23], `contracts/Design.md` §2.2).
    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Records a `pending` ballot ([BS-03], [BS-04], [BS-13]–[BS-16], [BS-23], [SM-35]) while
    /// `Open` and inside `[startTime, endTime)`. `DbBoard` uses the signature format of [DF-20]
    /// and [DF-21].
    fn submit_ballot(&self, ballot: BallotSubmission) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Sets the final status of each ballot of the batch, all or nothing, while `Open` or `Closed`;
    /// a final status never changes ([SM-36]).
    fn post_verification(&self, batch: BallotVerification) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Closed → Tallying` (`postTally`), once no ballot is pending. Binds the counted list
    /// and checks inline tally data against its reference ([TD-05], [DF-05]).
    fn post_tally(&self, tally: CipherTally) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Records a verifier's attestation of the posted tally or of a result, with its account key's
    /// signature over `keccak256(payload)` ([TD-15], [DF-13], [SM-22]): one per verifier per
    /// subject. The decryption window opens with *q* distinct tally attestations, if the counted
    /// list has at least `minCounted` entries ([TD-04], [TD-05]). Result attestations are accepted once that
    /// window opens and through the result deadline.
    fn attest(
        &self,
        attestation: Attestation,
        signature: Bytes,
    ) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Records a party's partial while the window is open: Core's own (leaf zero) first, as
    /// [`Submitter::Operator`], an authority's with its SSK signature over `keccak256(payload)` by
    /// the party-list leaf it names ([TD-04], [TD-11]–[TD-13], [SM-21], [SM-32]–[SM-34], [DF-13]).
    fn post_partial(
        &self,
        partial: PartialDecryption,
        submitter: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// Records Core's finding on a party's partial (`postPartialVerification`); informational, it
    /// changes no count and opens no `fail` (BA-23).
    fn post_partial_verification(
        &self,
        leaf: B256,
        valid: bool,
    ) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Tallying → Finished`, by anyone, with *q* distinct result attestations of
    /// `keccak256(result)` ([SM-22]).
    fn post_result(&self, result: Bytes) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// The board's events in order, from the start or after `from`, each with the cursor to
    /// resume after it; waits for new events instead of ending.
    fn events(&self, from: Option<Cursor>) -> BoxStream<'_, BoardResult<(Cursor, BoardEvent)>>;
}

/// The phase of a board (`contracts/Design.md` §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Before `initialize`.
    Uninitialized,
    /// Starting: DKG and key publication.
    Locked,
    /// InProgress: ballots accepted.
    Open,
    /// Stopped.
    Closed,
    /// Finishing.
    Tallying,
    /// Finished.
    Finished,
    /// Cancelled (terminal).
    Cancelled,
    /// Failed (terminal).
    Failed,
}

/// Who submits a DKG message or a partial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitter {
    /// Core-API as party *n*, with its operator key; the message's leaf is zero.
    Operator,
    /// An authority, with its SSK signature over `keccak256(payload)` ([DF-13], [DF-21]).
    Party {
        /// The signature, in the encoding of the party's credential kind.
        signature: Bytes,
    },
}

/// What a board returns for every append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The entry's position in the log.
    pub seq: u64,
    /// The entry's hash.
    pub entry_hash: B256,
    /// The log's head hash when the receipt was issued.
    pub head_hash: B256,
    /// The operator's EIP-191 signature over `entry_hash` (`r‖s‖v`).
    pub signature: Bytes,
}

/// One event of a board, as its entry or BBSC event carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardEvent {
    /// The configuration (kind 1).
    Configured(Box<Configuration>),
    /// A DKG message (kind 4).
    DkgMessage(DkgMessage),
    /// A transition (kind 9), `publishKeys` and `postPartialVerification` included.
    Transition(Transition),
    /// A ballot (kind 2).
    Ballot(Box<Ballot>),
    /// A batch of final statuses (kind 3).
    BallotVerification(BallotVerification),
    /// The cipher tally (kind 5).
    CipherTally(Box<CipherTally>),
    /// An attestation of the tally or of a result (kind 6).
    Attestation(Attestation),
    /// A partial decryption (kind 7).
    PartialDecryption(PartialDecryption),
    /// The result (kind 8).
    Result(ElectionResult),
}

/// Where an event stream resumes: opaque bytes, which the caller may store and pass back.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cursor(Vec<u8>);

impl Cursor {
    /// A cursor from stored bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes to store.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Why a board refused or failed a call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BoardError {
    /// The operation is not built yet.
    #[error("not implemented")]
    NotImplemented,
    /// The board's phase does not allow the call.
    #[error("not allowed in phase {0:?}")]
    WrongPhase(Phase),
    /// A managed no-chain board requires the DKG coordinator to publish keys and unlock.
    #[error("the DKG coordinator must publish keys and unlock this board")]
    ManagedDkg,
    /// The leaf is not an authority of the party list, or Core's own leaf is used from outside, or
    /// the operator names another leaf ([SM-32]).
    #[error("not a party of this board")]
    NotAParty,
    /// The submitter signature is missing or not by the party the payload names ([DF-13]).
    #[error("invalid submitter signature")]
    InvalidSignature,
    /// The payload does not belong to this board (e.g. another attempt's `session_id`).
    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),
    /// The log already has a DKG message with this payload's `(round, leaf, to)`, a partial of
    /// this party or an attestation of this verifier and subject ([DF-22]: told by the payload,
    /// never by the signature bytes).
    #[error("duplicate entry")]
    Duplicate,
    /// The leaf is not in the eligibility tree: a bad proof or fields of another leaf ([BS-03]).
    #[error("not eligible")]
    NotEligible,
    /// The ballot's leaf is in the party list ([BS-13], [SM-35]).
    #[error("party leaves cannot vote")]
    PartyLeaf,
    /// The time is outside the voting window ([BS-14]), or before the end time for `close`.
    #[error("outside the voting window")]
    OutsideWindow,
    /// The leaf has reached `maxBallotsPerLeaf` ([BS-15], [BS-23]).
    #[error("ballot cap reached")]
    CapReached,
    /// The re-voting policy refuses a further ballot of the leaf ([BS-16]).
    #[error("refused by the re-voting policy")]
    RevotePolicy,
    /// No ballot has this index.
    #[error("unknown ballot")]
    UnknownBallot,
    /// The ballot's status is final, or set earlier in the same batch ([SM-36]).
    #[error("the ballot's status is final")]
    FinalStatus,
    /// A ballot is still pending.
    #[error("a ballot is pending")]
    PendingBallots,
    /// The caller is not in the approved verifier set ([TD-15]).
    #[error("not an approved verifier")]
    NotAVerifier,
    /// The attested hash is not the posted tally's.
    #[error("not the posted tally")]
    NotThePostedTally,
    /// The decryption window has not opened ([TD-04], [TD-05]).
    #[error("the decryption window is not open")]
    WindowNotOpen,
    /// The deadline of this operation has passed.
    #[error("the deadline has passed")]
    DeadlinePassed,
    /// Core-API's partial comes first ([TD-11], [SM-21]).
    #[error("Core-API's partial is not recorded yet")]
    CorePartialFirst,
    /// The result lacks *q* distinct attestations of its hash ([SM-22]).
    #[error("the result is not attested")]
    NotAttested,
    /// The reason is unknown, or its condition does not hold ([BS-24], [SM-23]).
    #[error("failure not allowed")]
    FailNotAllowed,
    /// The store, the chain or the signer failed. The source is logged, never returned.
    #[error("board error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl From<BoardError> for ApiError {
    fn from(e: BoardError) -> Self {
        match e {
            BoardError::WrongPhase(_)
            | BoardError::ManagedDkg
            | BoardError::Duplicate
            | BoardError::OutsideWindow
            | BoardError::CapReached
            | BoardError::RevotePolicy
            | BoardError::FinalStatus
            | BoardError::PendingBallots
            | BoardError::NotThePostedTally
            | BoardError::WindowNotOpen
            | BoardError::DeadlinePassed
            | BoardError::CorePartialFirst
            | BoardError::NotAttested
            | BoardError::FailNotAllowed => Self::Conflict(e.to_string()),
            BoardError::NotAParty
            | BoardError::InvalidSignature
            | BoardError::NotEligible
            | BoardError::PartyLeaf
            | BoardError::NotAVerifier => Self::Forbidden(e.to_string()),
            BoardError::InvalidPayload(_) | BoardError::UnknownBallot => {
                Self::BadRequest(e.to_string())
            }
            BoardError::NotImplemented | BoardError::Internal(_) => Self::internal(e),
        }
    }
}
