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
//!   An abort's `data` is `abi.encode(BlobRef blame)`; a partial verification's `data` is
//!   `abi.encode(PartialVerification)`; the other actions have empty `data`.
//! - A ballot entry (kind 2) is [`Ballot`], with its fixed-size fields first, so a guard can read
//!   them by offset without loading the bytes. The board ID supplies the ballot signature's
//!   domain when verifying the log. The voter's signature is the entry's submitter signature.
//! - A verification entry (kind 3) is one batch, [`BallotVerification`], the shape #135 proposes
//!   for `postVerification`: a `rejected`'s reason code is in the witness slot, a `skipped`'s
//!   witness the newer verified ballot's index, and any other witness is zero.
//! - A cipher tally entry (kind 5) is [`CipherTally`]; `tally_hash` is the hash of its cipher
//!   tally.
//! - Result attestations share kind 6 with tally attestations, as data formats §6 has no kind for
//!   them and `tally_attestation.subject` already tells them apart: [`Attestation`]. A verifier
//!   signs `keccak256(payload)` with its account key as a kind-2 credential does ([DF-13],
//!   [DF-21]).
//! - A partial decryption entry (kind 7) is [`PartialDecryption`], a result entry (kind 8)
//!   [`ElectionResult`] (not `Result`, which would shadow the prelude's in this module).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use serde::{Deserialize, Serialize};

use crate::encoding::{
    BoardEntryKind, CredentialKind, Party, ballot_metadata, board_entry_hash,
    no_chain_ballot_signature_hash, session_id,
};
use crate::merkle::{Role, leaf, verify_proof};
use crate::signature::{eth_signed_message_hash, recover, verify_pop};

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
            /// Action data: `abi.encode(PublishedKeys)`, `abi.encode(BlobRef blame)`,
            /// `abi.encode(PartialVerification)`, `abi.encode(DkgRound)` or empty.
            bytes data;
        }

        /// Identifies a round in a signed open or close record ([KG-12]).
        #[derive(Debug, PartialEq, Eq)]
        struct DkgRound {
            bytes32 sessionId;
            uint16 round;
        }

        /// Payload of a ballot entry (kind 2).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct Ballot {
            /// The eligibility leaf of `role`, `kind`, `credential` and `weight`.
            bytes32 leaf;
            /// The ballot's index on the board: consecutive, from 0.
            uint64 index;
            /// `keccak256(payload)`.
            bytes32 payloadHash;
            /// The leaf's role code.
            uint8 role;
            /// The leaf's credential kind code.
            uint8 kind;
            /// The leaf's weight.
            uint64 weight;
            /// The no-chain board ID used in the signature metadata ([DF-20]).
            address boardId;
            /// The leaf's stored credential.
            bytes credential;
            /// The leaf's Merkle proof.
            bytes32[] merkleProof;
            /// Reference to the ballot bytes.
            BlobRef data;
            /// The ballot bytes, always on the board (BA-11).
            bytes payload;
        }

        /// Payload of a ballot verification entry (kind 3): one batch of equally long lists.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct BallotVerification {
            /// The ballots' indices.
            uint64[] indices;
            /// The final statuses: `BallotStatus` codes.
            uint8[] statuses;
            /// A `rejected`'s reason code, or a `skipped`'s witness index; zero otherwise.
            uint64[] witnesses;
        }

        /// Payload of a cipher tally entry (kind 5).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct CipherTally {
            /// Number of counted ballots.
            uint32 countedCount;
            /// Hash of the counted-ballot list.
            bytes32 countedListHash;
            /// The counted-ballot list.
            BlobRef countedList;
            /// The cipher tally; its `hash` is `tally_hash`.
            BlobRef cipherTally;
            /// The counted ballot indices, in ascending board index order.
            uint64[] countedIndices;
            /// The cipher tally bytes under calldata or storage; empty under off-chain DA.
            bytes cipherTallyBytes;
        }

        // The reference-only layout previously written by development builds.
        struct LegacyCipherTally {
            uint32 countedCount;
            bytes32 countedListHash;
            BlobRef countedList;
            BlobRef cipherTally;
        }

        /// Payload of an attestation entry (kind 6), of a tally or of a result.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct Attestation {
            /// The attempt's `session_id` ([DF-17]).
            bytes32 sessionId;
            /// An `AttestationSubject` code.
            uint8 subject;
            /// The attesting verifier's address.
            address verifier;
            /// The attested `tally_hash` or `result_hash`.
            bytes32 attestedHash;
        }

        /// Payload of a partial decryption entry (kind 7).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct PartialDecryption {
            /// The attempt's `session_id` ([DF-17]).
            bytes32 sessionId;
            /// The party's leaf; zero for Core-API.
            bytes32 leaf;
            /// Reference to the partial's bytes.
            BlobRef data;
            /// The partial's bytes under `calldata` or `storage`; empty under `offchain`.
            bytes payload;
        }

        /// Payload of a result entry (kind 8).
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct ElectionResult {
            /// `keccak256(result)`.
            bytes32 resultHash;
            /// The result bytes.
            bytes result;
        }

        /// The `data` of a `PartialVerification` transition: Core's finding, informational.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct PartialVerification {
            /// The party's leaf; zero for Core-API.
            bytes32 leaf;
            /// Whether its partial verified.
            bool valid;
        }
    }
}
pub use sol_types::{
    Attestation, Ballot, BallotVerification, CipherTally, Configuration, DkgMessage, DkgRound,
    ElectionResult, Eligibility, PartialDecryption, PartialVerification, PublishedKeys, Transition,
};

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
    /// `postPartialVerification`: Core's finding on a partial, informational; the phase stays.
    PartialVerification = 8,
    /// Opens a DKG round. Its signed timestamp starts the frozen round duration ([KG-12]).
    OpenDkgRound = 9,
    /// Closes a DKG round after every expected slot is authenticated ([KG-10], [KG-12]).
    CloseDkgRound = 10,
}

impl TryFrom<u8> for TransitionAction {
    type Error = crate::Error;

    fn try_from(code: u8) -> Result<Self, crate::Error> {
        Ok(match code {
            1 => Self::PublishKeys,
            2 => Self::Unlock,
            3 => Self::Stop,
            4 => Self::Close,
            5 => Self::Cancel,
            6 => Self::Abort,
            7 => Self::Fail,
            8 => Self::PartialVerification,
            9 => Self::OpenDkgRound,
            10 => Self::CloseDkgRound,
            _ => return Err(crate::Error::UnknownCode(code)),
        })
    }
}

impl From<TransitionAction> for u8 {
    fn from(action: TransitionAction) -> u8 {
        action as u8
    }
}

/// A ballot's status (BA-20): `pending` from submission, then one final status. **Proposed** codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BallotStatus {
    /// Not yet flagged; never a target of `postVerification`.
    Pending = 0,
    /// Verified.
    Verified = 1,
    /// Rejected, with a reason code.
    Rejected = 2,
    /// Not verified as a newer ballot of the leaf is, under `last_counts` only.
    Skipped = 3,
}

impl TryFrom<u8> for BallotStatus {
    type Error = crate::Error;

    fn try_from(code: u8) -> Result<Self, crate::Error> {
        Ok(match code {
            0 => Self::Pending,
            1 => Self::Verified,
            2 => Self::Rejected,
            3 => Self::Skipped,
            _ => return Err(crate::Error::UnknownCode(code)),
        })
    }
}

impl From<BallotStatus> for u8 {
    fn from(status: BallotStatus) -> u8 {
        status as u8
    }
}

/// What an [`Attestation`] attests. **Proposed** codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AttestationSubject {
    /// The posted cipher tally ([TD-15]).
    Tally = 1,
    /// A decrypted result ([SM-22]).
    Result = 2,
}

impl TryFrom<u8> for AttestationSubject {
    type Error = crate::Error;

    fn try_from(code: u8) -> Result<Self, crate::Error> {
        Ok(match code {
            1 => Self::Tally,
            2 => Self::Result,
            _ => return Err(crate::Error::UnknownCode(code)),
        })
    }
}

impl From<AttestationSubject> for u8 {
    fn from(subject: AttestationSubject) -> u8 {
        subject as u8
    }
}

/// A client-signed no-chain ballot request (ballot submission §7) [DF-19] [DF-20] [DF-21].
/// The board derives the leaf from `role`, `kind`, `credential` and `weight`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema), schema(as = SignedBallot))]
#[serde(deny_unknown_fields)]
pub struct BallotSubmission {
    /// Voter role code (1).
    #[serde(with = "ballot_code")]
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: Role,
    /// Signing credential kind (1 for P-256, 2 for secp256k1).
    #[serde(with = "ballot_code")]
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub kind: CredentialKind,
    /// The leaf's registered credential in lowercase 0x hex.
    #[serde(with = "crate::ids::strict_hex")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub credential: Bytes,
    /// The leaf's weight.
    pub weight: u64,
    /// Eligibility proof sibling hashes in lowercase 0x hex ([BS-03]).
    #[serde(rename = "merkle_proof", deserialize_with = "read_proof_nodes")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub proof: Vec<B256>,
    /// The safe-serialized proven ciphertext in lowercase 0x hex.
    #[serde(rename = "ct", with = "crate::ids::strict_hex")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub bytes: Bytes,
    /// The voter's signature in lowercase 0x hex ([BS-04], [DF-20], [DF-21]).
    #[serde(with = "crate::ids::strict_hex")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub signature: Bytes,
}

mod ballot_code {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    pub(super) fn serialize<T: Copy + Into<u8>, S: Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        (*value).into().serialize(serializer)
    }

    pub(super) fn deserialize<'de, T: TryFrom<u8, Error = crate::Error>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        T::try_from(u8::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

fn read_proof_nodes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<B256>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct ProofNode(#[serde(with = "crate::ids::strict_hex")] B256);

    Ok(Vec::<ProofNode>::deserialize(deserializer)?
        .into_iter()
        .map(|node| node.0)
        .collect())
}

impl Ballot {
    /// Whether the fields identify an eligible voter in `root` ([BS-03]).
    pub fn has_valid_proof(&self, root: B256) -> bool {
        self.role == u8::from(Role::Voter)
            && CredentialKind::try_from(self.kind).is_ok_and(|kind| {
                leaf(Role::Voter, kind, &self.credential, self.weight) == self.leaf
                    && verify_proof(root, self.leaf, &self.merkleProof)
            })
    }

    /// Whether `signature` authenticates the recorded payload hash for this board and leaf
    /// ([BS-04], [DF-20], [DF-21]). No-chain ballots use kinds 1 and 2.
    pub fn has_valid_signature(&self, signature: &[u8]) -> bool {
        CredentialKind::try_from(self.kind).is_ok_and(|kind| {
            matches!(kind, CredentialKind::P256 | CredentialKind::Secp256k1)
                && verify_pop(
                    kind,
                    &self.credential,
                    no_chain_ballot_signature_hash(
                        &ballot_metadata(U256::ZERO, self.boardId, self.leaf),
                        self.payloadHash,
                    ),
                    signature,
                )
        })
    }
}

/// Public bytes for a no-chain voter. Check against the signed configuration and publication
/// before use [DF-05]. No evaluation key or private key material is needed.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BallotInputs {
    /// Canonical ballot parameter bytes [BT-14].
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[serde(with = "crate::ids::strict_hex")]
    pub params: Bytes,
    /// Serialized compact public key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[serde(with = "crate::ids::strict_hex")]
    pub ek: Bytes,
    /// Serialized common reference string.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[serde(with = "crate::ids::strict_hex")]
    pub crs: Bytes,
}

/// One entry of a served no-chain board log, with both signatures (data formats §6, [DF-14]).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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
    /// For kind-2 ballot entries, the voter's signature over the no-chain ballot signature
    /// hash binds the attempt, leaf and ballot hash ([DF-20], [DF-21]). For DKG messages,
    /// partials and attestations, it covers `keccak256(payload)` ([DF-13]). Core's own
    /// entries have no submitter signature.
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
    /// A submitter signature is missing or invalid for the leaf, or a Core entry carries one.
    SubmitterSignature {
        /// The entry.
        seq: u64,
    },
}

/// Whether `sig` is `party`'s signature over `keccak256(payload)` in the encoding of its credential
/// kind ([DF-13], [DF-21]): the rules of [`verify_pop`], with the payload hash as the message.
/// Only kinds 1 and 2 sign DKG messages and partials; a kind-3 (EOA) credential is for proofs of
/// possession and replacement only ([DF-21], [EL-02]).
pub fn verify_submitter(party: &Party, payload: &[u8], sig: &[u8]) -> bool {
    verify_party_digest(party, keccak256(payload), sig)
}

/// Whether a party's P-256 or secp256k1 credential signed a precomputed digest
/// ([DF-21], [KG-08], [KG-09]).
pub fn verify_party_digest(party: &Party, digest: B256, sig: &[u8]) -> bool {
    CredentialKind::try_from(party.kind).is_ok_and(|kind| {
        matches!(kind, CredentialKind::P256 | CredentialKind::Secp256k1)
            && verify_pop(kind, &party.credential, digest, sig)
    })
}

/// Whether the verifier's account key signed `keccak256(payload)` as a kind-2 credential
/// ([DF-13], [DF-21]). Check membership against the board's configuration separately.
pub fn verify_attestation(verifier: Address, payload: &[u8], signature: &[u8]) -> bool {
    recover(keccak256(payload), signature) == Some(verifier)
}

fn has_party_signature(parties: &BTreeMap<B256, Party>, leaf: B256, entry: &BoardEntry) -> bool {
    match (&entry.submitter_signature, leaf.is_zero()) {
        (None, own) => own,
        (Some(sig), false) => parties
            .get(&leaf)
            .is_some_and(|p| verify_submitter(p, &entry.payload, sig)),
        (Some(_), true) => false,
    }
}

/// The configuration's strategy for objects that remain inline on a board (BA-11).
pub fn inline_strategy(storage_strategy: u8) -> u8 {
    if storage_strategy == 2 { 2 } else { 1 }
}

impl DkgMessage {
    /// Checks the board placement and inline commitment ([DF-05], [DF-06]).
    /// Off-chain bytes also need to be checked after fetching.
    pub fn has_valid_data(&self, strategy: u8) -> bool {
        self.data.strategy == strategy && self.data.matches_board_payload(&self.payload)
    }
}

impl CipherTally {
    /// Decodes a logged tally for board events and storage replay. Older reference-only entries
    /// remain readable, with empty inline data. The second value is the validated count,
    /// which is absent for legacy entries.
    pub fn decode_logged(bytes: &[u8]) -> alloy_sol_types::Result<(Self, Option<u32>)> {
        // A decode alone can ignore trailing ABI words. Match the original encoding to
        // recognize exactly the old layout, even if it can also be parsed as the new one.
        if let Ok(legacy) = sol_types::LegacyCipherTally::abi_decode_validate(bytes)
            && legacy.abi_encode() == bytes
        {
            return Ok((
                Self {
                    countedCount: legacy.countedCount,
                    countedListHash: legacy.countedListHash,
                    countedList: legacy.countedList,
                    cipherTally: legacy.cipherTally,
                    ..Self::default()
                },
                None,
            ));
        }
        let tally = Self::abi_decode_validate(bytes)?;
        let count = tally
            .checked_count()
            .filter(|_| tally.has_valid_cipher_tally());
        Ok((tally, count))
    }

    /// Returns the length of the canonical list if the count and both commitments to that list
    /// agree ([TD-05], [DF-05]). The board separately checks which indices it counted.
    pub fn checked_count(&self) -> Option<u32> {
        let count = u32::try_from(self.countedIndices.len()).ok()?;
        (count == self.countedCount
            && self.countedIndices.windows(2).all(|pair| pair[0] < pair[1])
            && matches!(self.countedList.strategy, 1 | 2)
            && self.countedListHash == self.countedList.hash
            && self
                .countedList
                .matches_board_payload(&self.countedIndices.abi_encode()))
        .then_some(count)
    }

    /// Checks the cipher tally's inline bytes or off-chain reference ([DF-05]).
    pub fn has_valid_cipher_tally(&self) -> bool {
        self.cipherTally
            .matches_board_payload(&self.cipherTallyBytes)
    }
}

impl PartialDecryption {
    /// Checks the partial's inline bytes or off-chain reference ([DF-05]).
    pub fn has_valid_data(&self) -> bool {
        self.data.matches_board_payload(&self.payload)
    }
}

/// Checks a served board log from its first entry ([DF-14]): consecutive `seq` from 0, each
/// `prev_hash` the previous `entry_hash` (zero first), each `entry_hash` the hash of its fields,
/// each operator signature recovering to `operator`, entry 0 a configuration, and valid DKG,
/// ballot, attestation and partial submitter signatures ([DF-13], [BS-04], [DF-20], [DF-21]).
/// Ballot proofs are checked against the configuration's eligibility root ([BS-03]).
/// The counted list, inline cipher tally, inline partials and result are checked against their hashes.
///
/// The first ballot supplies the board ID. Use [`verify_log_for_board`] to verify against an
/// independently known board ID. DKG messages, attestations and partials must name the
/// same session, which is bound to the board ID when one is known.
pub fn verify_log(entries: &[BoardEntry], operator: Address) -> Result<(), LogError> {
    verify_log_inner(entries, operator, None)
}

/// Like [`verify_log`], with the ballot signature domain and the DKG, attestation and
/// partial session fixed to the expected `board_id` ([DF-13], [DF-14]).
pub fn verify_log_for_board(
    entries: &[BoardEntry],
    operator: Address,
    board_id: Address,
) -> Result<(), LogError> {
    verify_log_inner(entries, operator, Some(board_id))
}

fn verify_log_inner(
    entries: &[BoardEntry],
    operator: Address,
    board_id: Option<Address>,
) -> Result<(), LogError> {
    if entries.is_empty() {
        return Err(LogError::NoConfiguration);
    }
    let mut verifier = BoardLogVerifier::new(operator, board_id);
    for entry in entries {
        verifier.verify_entry(entry)?;
    }
    Ok(())
}

/// Incremental signature and chain verification for board log readers ([DF-13], [DF-14]).
/// Entries must be supplied in order, starting with the configuration.
pub struct BoardLogVerifier {
    operator: Address,
    board_id: Option<Address>,
    seq: u64,
    prev: B256,
    parties: BTreeMap<B256, Party>,
    verifiers: Vec<Address>,
    root: B256,
    storage_strategy: u8,
    expected_session: Option<B256>,
}

impl BoardLogVerifier {
    /// Starts a verifier, optionally binding domains to an independently known board ID.
    pub fn new(operator: Address, board_id: Option<Address>) -> Self {
        Self {
            operator,
            board_id,
            seq: 0,
            prev: B256::ZERO,
            parties: BTreeMap::new(),
            verifiers: Vec::new(),
            root: B256::ZERO,
            storage_strategy: 0,
            expected_session: board_id.map(|id| session_id(U256::ZERO, id)),
        }
    }

    /// Verifies the next entry. Discard the verifier after any error.
    pub fn verify_entry(&mut self, e: &BoardEntry) -> Result<(), LogError> {
        let seq = self.seq;
        if seq == 0 && e.kind != u8::from(BoardEntryKind::Configuration) {
            return Err(LogError::NoConfiguration);
        }
        if e.seq != seq || e.prev_hash != self.prev {
            return Err(LogError::Chain { seq });
        }
        if e.entry_hash != board_entry_hash(e.seq, e.prev_hash, e.kind, &e.payload, e.timestamp) {
            return Err(LogError::EntryHash { seq });
        }
        if recover(eth_signed_message_hash(e.entry_hash), &e.signature) != Some(self.operator) {
            return Err(LogError::OperatorSignature { seq });
        }
        let payload = LogError::Payload { seq };
        let submitter = LogError::SubmitterSignature { seq };
        match BoardEntryKind::try_from(e.kind) {
            Ok(BoardEntryKind::Configuration) if seq == 0 => {
                let configuration = Configuration::abi_decode(&e.payload).map_err(|_| payload)?;
                self.root = configuration.eligibility.root;
                self.storage_strategy = configuration.config.storageStrategy;
                for party in configuration.parties {
                    self.parties.entry(party.leaf).or_insert(party);
                }
                self.verifiers = configuration.config.verifierPolicy.verifiers;
                if e.submitter_signature.is_some() {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::Ballot) => {
                let ballot = Ballot::abi_decode_validate(&e.payload).map_err(|_| payload)?;
                if self.board_id.is_none() {
                    let session = session_id(U256::ZERO, ballot.boardId);
                    if *self.expected_session.get_or_insert(session) != session {
                        return Err(payload);
                    }
                }
                if ballot.boardId != *self.board_id.get_or_insert(ballot.boardId)
                    || ballot.leaf.is_zero()
                    || self.parties.contains_key(&ballot.leaf)
                    || !ballot.has_valid_proof(self.root)
                    || ballot.data.strategy != inline_strategy(self.storage_strategy)
                    || ballot.payloadHash != ballot.data.hash
                    || !ballot.data.matches_board_payload(&ballot.payload)
                {
                    return Err(payload);
                }
                if !e
                    .submitter_signature
                    .as_ref()
                    .is_some_and(|sig| ballot.has_valid_signature(sig))
                {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::BallotVerification) => {
                let batch =
                    BallotVerification::abi_decode_validate(&e.payload).map_err(|_| payload)?;
                if batch.indices.len() != batch.statuses.len()
                    || batch.indices.len() != batch.witnesses.len()
                {
                    return Err(payload);
                }
                if e.submitter_signature.is_some() {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::DkgMessage) => {
                let m = DkgMessage::abi_decode(&e.payload).map_err(|_| payload)?;
                if m.sessionId != *self.expected_session.get_or_insert(m.sessionId) {
                    return Err(payload);
                }
                if !has_party_signature(&self.parties, m.leaf, e) {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::CipherTally) => {
                let (tally, checked_count) =
                    CipherTally::decode_logged(&e.payload).map_err(|_| payload)?;
                if checked_count.is_none()
                    || tally.cipherTally.strategy != self.storage_strategy
                    || tally.countedList.strategy != inline_strategy(self.storage_strategy)
                {
                    return Err(payload);
                }
                if e.submitter_signature.is_some() {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::TallyAttestation) => {
                let a = Attestation::abi_decode_validate(&e.payload).map_err(|_| payload)?;
                if AttestationSubject::try_from(a.subject).is_err()
                    || a.sessionId != *self.expected_session.get_or_insert(a.sessionId)
                {
                    return Err(payload);
                }
                if a.verifier == self.operator
                    || !self.verifiers.contains(&a.verifier)
                    || !e
                        .submitter_signature
                        .as_ref()
                        .is_some_and(|sig| verify_attestation(a.verifier, &e.payload, sig))
                {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::PartialDecryption) => {
                let p = PartialDecryption::abi_decode_validate(&e.payload).map_err(|_| payload)?;
                if p.sessionId != *self.expected_session.get_or_insert(p.sessionId)
                    || p.data.strategy != self.storage_strategy
                    || !p.has_valid_data()
                {
                    return Err(payload);
                }
                if !has_party_signature(&self.parties, p.leaf, e) {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::Result) => {
                let result =
                    ElectionResult::abi_decode_validate(&e.payload).map_err(|_| payload)?;
                if result.resultHash != keccak256(&result.result) {
                    return Err(payload);
                }
                if e.submitter_signature.is_some() {
                    return Err(submitter);
                }
            }
            Ok(BoardEntryKind::Transition) => {
                let t = Transition::abi_decode(&e.payload).map_err(|_| payload)?;
                if t.action == u8::from(TransitionAction::PartialVerification) {
                    PartialVerification::abi_decode_validate(&t.data).map_err(|_| payload)?;
                }
                if matches!(
                    TransitionAction::try_from(t.action),
                    Ok(TransitionAction::OpenDkgRound | TransitionAction::CloseDkgRound)
                ) {
                    let round = DkgRound::abi_decode_validate(&t.data).map_err(|_| payload)?;
                    if !t.reason.is_empty()
                        || round.sessionId != *self.expected_session.get_or_insert(round.sessionId)
                    {
                        return Err(payload);
                    }
                }
                if e.submitter_signature.is_some() {
                    return Err(submitter);
                }
            }
            _ => return Err(payload),
        }
        self.prev = e.entry_hash;
        self.seq += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::SigningKey;

    use super::*;

    fn sign(key: &SigningKey, hash: B256) -> Bytes {
        let (sig, id) = key
            .sign_prehash_recoverable(eth_signed_message_hash(hash).as_slice())
            .unwrap();
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(27 + id.to_byte());
        bytes.into()
    }

    fn entry(
        key: &SigningKey,
        seq: u64,
        prev_hash: B256,
        kind: BoardEntryKind,
        payload: Vec<u8>,
    ) -> BoardEntry {
        let entry_hash = board_entry_hash(seq, prev_hash, kind.into(), &payload, 1_900_000_000);
        BoardEntry {
            seq,
            prev_hash,
            kind: kind.into(),
            payload: payload.into(),
            timestamp: 1_900_000_000,
            entry_hash,
            signature: sign(key, entry_hash),
            submitter_signature: None,
        }
    }

    /// [DF-21] A kind-3 (EOA) party's EIP-191 signature is not a submitter signature; the same
    /// key as a kind-2 party signing the raw digest is.
    #[test]
    fn verify_submitter_refuses_kind_3() {
        let key = SigningKey::from_slice(&[2; 32]).unwrap();
        let address = Address::from_raw_public_key(
            &key.verifying_key().to_encoded_point(false).as_bytes()[1..],
        );
        let payload = b"payload";
        let hash = keccak256(payload);
        let party = |kind: CredentialKind| Party {
            leaf: B256::repeat_byte(1),
            kind: kind.into(),
            credential: address.to_vec().into(),
        };
        let eip191 = sign(&key, hash);
        assert!(!verify_submitter(
            &party(CredentialKind::Eoa),
            payload,
            &eip191
        ));
        let (raw, id) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut raw = raw.to_bytes().to_vec();
        raw.push(27 + id.to_byte());
        assert!(verify_submitter(
            &party(CredentialKind::Secp256k1),
            payload,
            &raw
        ));
    }

    /// [TD-05] A legacy entry's count remains visible for inspection but is unvalidated.
    #[test]
    fn decode_logged_keeps_legacy_tallies_readable() {
        let legacy = sol_types::LegacyCipherTally {
            countedCount: 2,
            countedListHash: B256::repeat_byte(1),
            countedList: Default::default(),
            cipherTally: Default::default(),
        };
        let (tally, checked_count) = CipherTally::decode_logged(&legacy.abi_encode()).unwrap();
        assert_eq!(tally.countedCount, 2);
        assert_eq!(tally.countedListHash, legacy.countedListHash);
        assert!(tally.countedIndices.is_empty());
        assert!(tally.cipherTallyBytes.is_empty());
        assert_eq!(checked_count, None);
    }

    /// [DF-14] A configuration and Core's own entries verify; another operator, a changed byte or a
    /// submitter signature on Core's own entry do not.
    #[test]
    fn verify_log_checks_chain_and_signatures() {
        let key = SigningKey::from_slice(&[1; 32]).unwrap();
        let operator = Address::from_raw_public_key(
            &key.verifying_key().to_encoded_point(false).as_bytes()[1..],
        );
        let config = entry(
            &key,
            0,
            B256::ZERO,
            BoardEntryKind::Configuration,
            Configuration::default().abi_encode(),
        );
        let own = DkgMessage {
            to: BROADCAST,
            ..Default::default()
        };
        let dkg = entry(
            &key,
            1,
            config.entry_hash,
            BoardEntryKind::DkgMessage,
            own.abi_encode(),
        );
        let unlock = Transition {
            action: TransitionAction::Unlock.into(),
            ..Default::default()
        };
        let last = entry(
            &key,
            2,
            dkg.entry_hash,
            BoardEntryKind::Transition,
            unlock.abi_encode(),
        );
        let log = vec![config, dkg, last];
        assert_eq!(verify_log(&log, operator), Ok(()));
        assert_eq!(
            verify_log(&log[1..], operator),
            Err(LogError::NoConfiguration)
        );
        assert_eq!(
            verify_log(&log, Address::ZERO),
            Err(LogError::OperatorSignature { seq: 0 })
        );

        let mut changed = log.clone();
        changed[1].timestamp += 1;
        assert_eq!(
            verify_log(&changed, operator),
            Err(LogError::EntryHash { seq: 1 })
        );
        let mut changed = log.clone();
        changed[1].submitter_signature = Some(changed[1].signature.clone());
        assert_eq!(
            verify_log(&changed, operator),
            Err(LogError::SubmitterSignature { seq: 1 })
        );
        let mut changed = log;
        changed.swap(1, 2);
        assert_eq!(
            verify_log(&changed, operator),
            Err(LogError::Chain { seq: 1 })
        );
    }
}
