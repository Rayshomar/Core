//! The bulletin-board abstraction (`src/Design.md` §7, BA-10): the BBSC's logical operations and a
//! stream of its events, implemented by `EvmBoard` (#51) and by [`DbBoard`] in no-chain mode.
//!
//! One board is one election attempt, as one BBSC is. The trait has no SQL or `seq` arithmetic, so
//! `EvmBoard` implements it as well; ballots, verification, tally, attestations, partials and the
//! result come with #38.
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35):
//! - The payloads are the structs of [`protocol::board`]; [`BoardEvent`] has one variant per entry
//!   kind of this slice (configuration, DKG message, transition), `publishKeys` included as a
//!   transition.
//! - Every append returns a [`Receipt`]: `seq`, `entry_hash`, the log's `head_hash` when it was
//!   issued, and the operator's EIP-191 signature over `entry_hash`, which covers `seq` and the
//!   whole log before it. On the no-chain board it is the entry's own signature.
//! - [`BulletinBoard::events`] streams every event from the start, or after a [`Cursor`] it
//!   returned before, and then waits for new ones; a cursor is opaque bytes the caller may store.
//! - A refused call appends nothing and returns a [`BoardError`] other than `Internal`.

pub mod db;

use std::fmt;

use alloy_primitives::{Address, Bytes, U256};
use futures_util::stream::BoxStream;
use protocol::board::{Configuration, DkgMessage, Eligibility, PublishedKeys, Transition};
use protocol::encoding::{B256, BlobRef, ElectionConfig, Party};

use crate::error::ApiError;
use crate::secrets::BoxFuture;

pub use db::{DbBoard, LogPage};

/// A board's result type.
pub type BoardResult<T> = Result<T, BoardError>;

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
    fn publish_keys(&self, keys: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked → Open`, once the keys are published.
    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Open → Closed` before the end time.
    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Open → Closed` at the end time.
    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked` or `Open → Cancelled`.
    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `Locked → Failed`: the DKG cannot complete; records the reason and the blame output.
    fn abort(&self, reason: String, blame: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>>;

    /// `→ Failed` under the conditions of `contracts/Design.md` §2.2 (#38); refused before
    /// `Closed`.
    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>>;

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

/// Who submits a DKG message.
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
    /// A transition (kind 9), `publishKeys` included.
    Transition(Transition),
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
    /// The log already has a DKG message with this payload's `(round, leaf, to)` ([DF-22]: told
    /// by the payload, never by the signature bytes).
    #[error("duplicate DKG message")]
    Duplicate,
    /// The store, the chain or the signer failed. The source is logged, never returned.
    #[error("board error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl From<BoardError> for ApiError {
    fn from(e: BoardError) -> Self {
        match e {
            BoardError::WrongPhase(_) | BoardError::Duplicate => Self::Conflict(e.to_string()),
            BoardError::NotAParty | BoardError::InvalidSignature => Self::Forbidden(e.to_string()),
            BoardError::InvalidPayload(_) => Self::BadRequest(e.to_string()),
            BoardError::NotImplemented | BoardError::Internal(_) => Self::internal(e),
        }
    }
}
