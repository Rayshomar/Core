//! Payloads of the board entries and the check of a served no-chain log (`docs/protocols/
//! data-formats.md` §6, ADR-0067, ADR-0069 point 5).
//!
//! **Proposed** (until data formats §6 and the BBSC interface of #125 fix them, #35):
//! - The payload of an entry is `abi.encode(value)` of one struct below (`SolValue::abi_encode`),
//!   the data of a BBSC event with that struct as its only field: [`Configuration`] for kind 1,
//!   [`DkgMessage`] for kind 4, [`Transition`] for kind 9.
//! - The configuration entry carries the `ElectionConfig`, the party list (Core-API last, as party
//!   *n*), *t*, the [`Eligibility`] group and `testElection` ([DF-15]). Only the first three are
//!   covered by `config_hash` ([DF-07]), so `testElection` and the eligibility group sit outside
//!   `ElectionConfig` and the encoding vectors do not change.
//! - A DKG message names its sender's party-list leaf (zero for Core-API), `to` is a party index or
//!   [`BROADCAST`], and its data is a BlobRef plus the bytes themselves under `calldata` or
//!   `storage` (empty under `offchain`). An authority signs `keccak256(payload)` with its SSK in the
//!   encoding of its credential kind ([DF-21]: kind 1 P-256, kind 2 secp256k1 over the hash
//!   itself), and Core stores that signature in the entry ([DF-13]).
//! - `publishKeys` has no entry kind of its own (ADR-0069 point 5): it is a kind-9 [`Transition`]
//!   with action [`TransitionAction::PublishKeys`] whose `data` is `abi.encode(PublishedKeys)`.
//!   An abort's `data` is `abi.encode(BlobRef blame)`; the other actions have empty `data`.

use alloy_primitives::{Address, B256, Bytes};

#[allow(missing_docs)] // the documentation is the module's and the field comments
mod sol_types {
    use crate::encoding::{BlobRef, ElectionConfig, Party};

    alloy_sol_types::sol! {
        /// The eligibility group of a board, set with its configuration and not covered by
        /// `config_hash` (contracts/Design.md §2.1, eligibility §3).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct Eligibility {
            /// Root of the eligibility tree.
            bytes32 root;
            /// The published leaf list.
            BlobRef leafList;
            /// The published registration statistics ([EL-14]).
            BlobRef registrationStats;
            /// Number of voter leaves.
            uint32 voterCount;
            /// Number of authority leaves.
            uint32 authorityCount;
        }

        /// Payload of the configuration entry (kind 1), the board's first entry.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct Configuration {
            /// The configuration group.
            ElectionConfig config;
            /// The ordered party list, Core-API last.
            Party[] parties;
            /// The threshold *t*.
            uint8 t;
            /// The eligibility group.
            Eligibility eligibility;
            /// Whether this is a test election: always true on the no-chain board ([DF-15]).
            bool testElection;
        }

        /// Payload of a DKG message entry (kind 4).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct DkgMessage {
            /// The attempt's `session_id` ([DF-17]).
            bytes32 sessionId;
            /// DKG round, from 0.
            uint16 round;
            /// The sender's party-list leaf; zero for Core-API.
            bytes32 leaf;
            /// Recipient party index, or `BROADCAST`.
            uint16 to;
            /// Reference to the message bytes.
            BlobRef data;
            /// The message bytes under `calldata` or `storage`; empty under `offchain`.
            bytes payload;
        }

        /// The keys `publishKeys` records: the `data` of a `PublishKeys` transition.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct PublishedKeys {
            /// Encryption key.
            BlobRef ek;
            /// Evaluation key.
            BlobRef evk;
            /// Common reference string.
            BlobRef crs;
            /// The verification key of each party, in party-list order.
            BlobRef[] vks;
            /// Hash of the DKG transcript.
            bytes32 transcriptHash;
        }

        /// Payload of a transition entry (kind 9).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct Transition {
            /// A `TransitionAction` code.
            uint8 action;
            /// Reason of an abort, a cancel or a failure; empty otherwise.
            string reason;
            /// Action data: `abi.encode(PublishedKeys)`, `abi.encode(BlobRef blame)` or empty.
            bytes data;
        }
    }
}
pub use sol_types::{Configuration, DkgMessage, Eligibility, PublishedKeys, Transition};

/// The `to` of a DKG message sent to every party.
pub const BROADCAST: u16 = u16::MAX;

/// Action code of a [`Transition`] entry. **Proposed** codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TransitionAction {
    /// `publishKeys`: the keys are recorded; the phase stays `Locked`.
    PublishKeys = 1,
    /// `unlock()`: `Locked → Open`.
    Unlock = 2,
    /// `stop()`: `Open → Closed`, before the end time.
    Stop = 3,
    /// `close()`: `Open → Closed`, at the end time.
    Close = 4,
    /// `cancel()`: `Locked` or `Open → Cancelled`.
    Cancel = 5,
    /// `abort(reason)`: `Locked → Failed`, the DKG cannot complete.
    Abort = 6,
    /// `fail(reason)`: `→ Failed` under the conditions of contracts/Design.md §2.2.
    Fail = 7,
}

impl From<TransitionAction> for u8 {
    fn from(action: TransitionAction) -> u8 {
        action as u8
    }
}

/// One entry of a served no-chain board log, with both signatures (data formats §6, [DF-14]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardEntry {
    /// Position in the attempt's log, from 0.
    pub seq: u64,
    /// `entry_hash` of entry `seq − 1`; zero for the first.
    pub prev_hash: B256,
    /// A [`BoardEntryKind`](crate::encoding::BoardEntryKind) code.
    pub kind: u8,
    /// `abi.encode` of the entry's payload struct.
    pub payload: Bytes,
    /// Core's clock, whole Unix seconds.
    pub timestamp: u64,
    /// [`board_entry_hash`](crate::encoding::board_entry_hash) of the fields above.
    pub entry_hash: B256,
    /// Core's operator signature over `entry_hash` (EIP-191, `r‖s‖v`).
    pub signature: Bytes,
    /// The submitter's signature over `keccak256(payload)` ([DF-13]); `None` for Core's own entries.
    pub submitter_signature: Option<Bytes>,
}

/// Why a served log fails [`verify_log`]; `seq` is the first entry found wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// The log is empty, or its first entry is not a configuration entry.
    NoConfiguration,
    /// `seq` is not the entry's position, or `prev_hash` not the previous `entry_hash`.
    Chain {
        /// The entry.
        seq: u64,
    },
    /// `entry_hash` is not the hash of the entry's fields.
    EntryHash {
        /// The entry.
        seq: u64,
    },
    /// The operator signature does not recover to the operator.
    OperatorSignature {
        /// The entry.
        seq: u64,
    },
    /// The payload does not decode for its kind, or its kind is unknown.
    Payload {
        /// The entry.
        seq: u64,
    },
    /// A DKG message's submitter signature is missing or not by the party its leaf names, or one
    /// of Core's own entries carries one.
    SubmitterSignature {
        /// The entry.
        seq: u64,
    },
}

/// Checks a served board log from its first entry ([DF-14]): consecutive `seq` from 0, each
/// `prev_hash` the previous `entry_hash` (zero first), each `entry_hash` the hash of its fields,
/// each operator signature recovering to `operator`, entry 0 a configuration, and each DKG
/// message's submitter signature valid for the party-list leaf it names ([DF-13]).
pub fn verify_log(entries: &[BoardEntry], operator: Address) -> Result<(), LogError> {
    let _ = (entries, operator);
    todo!("#35")
}
