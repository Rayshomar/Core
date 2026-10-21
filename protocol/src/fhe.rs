//! TFHE parameters, ballot shapes, safe (de)serialization of TFHE objects and ballot proof
//! verification: `docs/protocols/data-formats.md` §2 ([DF-01]–[DF-04], [SM-04]),
//! `docs/protocols/ballot-types.md` §1 ([BT-03], [BT-09]), `docs/protocols/ballot-submission.md`
//! §1 and §5 ([SM-03]), `docs/protocols/key-generation.md` §1 (`tfhe_params`, `crs_max_bits`).
//!
//! Features: everything here except [`verify_ballot`] is in the default `client` feature and
//! builds for wasm32. `server` adds [`verify_ballot`], which expands ballots homomorphically and
//! is native only. `test-keys` adds [`test_keys`].
//!
//! Untrusted bytes are read only through [`safe_deserialize`] and [`read_ballot`], never with raw
//! `bincode` ([DF-04]).

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tfhe::named::Named;
use tfhe::zk::CompactPkeCrs;
use tfhe::{CompactPublicKey, ProvenCompactCiphertextList, ServerKey, Unversionize, Versionize};

use crate::encoding::{Address, B256, U256};

#[cfg(feature = "test-keys")]
pub mod test_keys;

/// Errors of TFHE object handling and ballot verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A `tfhe_params` identifier this build does not support.
    UnknownParams,
    /// A ballot shape without entries, or with an integer entry that is not a whole number of
    /// blocks (ballot types §1).
    InvalidShape,
    /// Bytes over the object kind's size limit, refused before parsing ([DF-02]).
    TooLarge,
    /// Bytes that safe deserialization refuses: header, type, version, truncated or corrupt data
    /// ([DF-01], [DF-04]).
    Malformed,
    /// A ballot that does not conform to the parameter set, the CRS or the shape: the number and
    /// kinds of entries ([DF-03]).
    NotConformant,
    /// `keccak256(ct)` differs from the `payload_hash` (ballot submission §5).
    PayloadHashMismatch,
    /// The ZK proof does not verify against the CRS, the EK and the rebuilt metadata ([SM-03]).
    ProofRejected,
    /// The EvK has no casting key, so the ballot cannot be expanded in the sanitizing mode
    /// ([BT-09]).
    NoCastingKey,
    /// Serialization failed, e.g. the object is over its kind's size limit.
    Serialization,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownParams => "unknown TFHE parameter set",
            Self::InvalidShape => "invalid ballot shape",
            Self::TooLarge => "TFHE object over its size limit",
            Self::Malformed => "malformed TFHE object",
            Self::NotConformant => "ballot not conformant to the parameters, CRS or shape",
            Self::PayloadHashMismatch => "payload hash mismatch",
            Self::ProofRejected => "ballot proof rejected",
            Self::NoCastingKey => "evaluation key without casting key",
            Self::Serialization => "TFHE serialization failed",
        })
    }
}

impl std::error::Error for Error {}

/// TFHE parameter set of an election: compute, compact-public-key and casting parameters
/// (`tfhe_params`, key generation §1). Recorded on the BBSC by its [`id`](Self::id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TfheParams {
    /// Compute `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, compact public key
    /// `PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, casting
    /// `PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (src/Design.md §12).
    V1,
}

impl TfheParams {
    /// The identifier recorded on the BBSC (`ElectionConfig.tfheParams`).
    pub fn id(self) -> &'static str {
        todo!("#23")
    }

    /// The parameter set with identifier `id`; [`Error::UnknownParams`] for any other.
    pub fn from_id(id: &str) -> Result<Self, Error> {
        let _ = id;
        todo!("#23")
    }

    /// The TFHE-rs configuration: compute parameters, with the dedicated compact-public-key and
    /// casting parameters.
    pub fn config(self) -> tfhe::Config {
        todo!("#23")
    }
}

/// Kind of one ballot entry ([BT-03]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// An `FheBool`: one block, 0 or 1.
    Bool,
    /// An unsigned integer of this many bits, a whole number of blocks (ballot types §1).
    Uint(u16),
}

/// The number and kinds of entries a ballot type declares for its parameters ([BT-03]); each
/// ballot type builds it (#24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotShape(pub Vec<EntryKind>);

/// `crs_max_bits` for ballots of `shape` (key generation §1): enough plaintext bits for every
/// block of the shape in one proven list. [`Error::InvalidShape`] for an empty or
/// non-block-aligned shape.
pub fn crs_max_bits(params: TfheParams, shape: &BallotShape) -> Result<usize, Error> {
    let _ = (params, shape);
    todo!("#23")
}

/// Kind of TFHE object read from outside, each with its size limit ([DF-02]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// EK, a `CompactPublicKey`.
    Ek,
    /// EvK, a `ServerKey` with its casting key.
    Evk,
    /// CRS, a `CompactPkeCrs`.
    Crs,
    /// Ballot, a `ProvenCompactCiphertextList`.
    Ballot,
}

impl ObjectKind {
    /// Largest accepted serialized size in bytes; larger input is refused before parsing.
    pub fn size_limit(self) -> u64 {
        todo!("#23")
    }
}

/// A TFHE object with its [`ObjectKind`], written with [`safe_serialize`].
pub trait TfheObject: Serialize + Versionize + Named {
    /// The object's kind.
    const KIND: ObjectKind;
}

/// A TFHE object [`safe_deserialize`] may read. Ballots are not: they are read with
/// [`read_ballot`], which also checks conformance ([DF-03]).
pub trait SafeDeserialize: TfheObject + DeserializeOwned + Unversionize {}

impl TfheObject for CompactPublicKey {
    const KIND: ObjectKind = ObjectKind::Ek;
}
impl SafeDeserialize for CompactPublicKey {}

impl TfheObject for ServerKey {
    const KIND: ObjectKind = ObjectKind::Evk;
}
impl SafeDeserialize for ServerKey {}

impl TfheObject for CompactPkeCrs {
    const KIND: ObjectKind = ObjectKind::Crs;
}
impl SafeDeserialize for CompactPkeCrs {}

impl TfheObject for ProvenCompactCiphertextList {
    const KIND: ObjectKind = ObjectKind::Ballot;
}

/// The canonical bytes of `obj`: TFHE-rs safe serialization with its versioned header, within
/// the kind's size limit ([DF-01]).
pub fn safe_serialize<T: TfheObject>(obj: &T) -> Result<Vec<u8>, Error> {
    let _ = obj;
    todo!("#23")
}

/// Reads an object written by [`safe_serialize`], refusing bytes over the kind's size limit
/// before parsing ([DF-01], [DF-02], [SM-04]). Never panics, and never allocates more than the
/// limit, whatever the input.
pub fn safe_deserialize<T: SafeDeserialize>(bytes: &[u8]) -> Result<T, Error> {
    let _ = bytes;
    todo!("#23")
}

/// Reads a ballot with the size limit and conformance to `params`, `crs` and `shape`: one proven
/// list whose entries have exactly the number and kinds of `shape`, which the CRS covers
/// ([DF-02], [DF-03]). The proof is not verified here.
pub fn read_ballot(
    params: TfheParams,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    bytes: &[u8],
) -> Result<ProvenCompactCiphertextList, Error> {
    let _ = (params, crs, shape, bytes);
    todo!("#23")
}

/// What a host reads from the BBSC about an election attempt (wasm/Design.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectionContext {
    /// Chain ID; `0` in no-chain mode.
    pub chain_id: U256,
    /// BBSC address; the board ID in no-chain mode (data formats §5).
    pub bbsc_address: Address,
    /// Attempt number.
    pub attempt: u32,
    /// Ballot type `id`, e.g. `single_choice/v1`.
    pub ballot_type: String,
    /// `params_hash` of the ballot parameters ([BT-14]).
    pub params_hash: B256,
    /// keccak256 of the EK bytes.
    pub ek_hash: B256,
    /// keccak256 of the CRS bytes.
    pub crs_hash: B256,
    /// keccak256 of the EvK bytes.
    pub evk_hash: B256,
    /// TFHE parameter set.
    pub tfhe_params: TfheParams,
    /// Re-voting policy code (BA-20).
    pub revote_policy: u8,
    /// Storage strategy code (BA-11).
    pub storage_strategy: u8,
    /// Tally width *W* in bits (ballot types §1.2).
    pub tally_width: u8,
}

/// The public keys a ballot is verified and expanded with.
#[cfg(feature = "server")]
#[derive(Clone, Copy)]
pub struct ElectionKeys<'a> {
    /// EK the ballot is encrypted under.
    pub ek: &'a CompactPublicKey,
    /// EvK, whose casting key expands the ballot.
    pub evk: &'a ServerKey,
    /// CRS of the ballot proofs.
    pub crs: &'a CompactPkeCrs,
}

/// Verifies a ballot as Core-API and verifiers do (ballot submission §5): checks
/// `keccak256(ct) == payload_hash`, reads it with [`read_ballot`], verifies its proof against
/// the metadata rebuilt from `ctx.chain_id`, `ctx.bbsc_address` and `leaf` ([SM-03]), and expands
/// it in the sanitizing mode with the casting key of `keys.evk`, so the entries come out under
/// the compute parameters ([BT-09]). Uses only `keys`, never a thread's server key.
#[cfg(feature = "server")]
pub fn verify_ballot(
    ctx: &ElectionContext,
    leaf: B256,
    payload_hash: B256,
    ct: &[u8],
    shape: &BallotShape,
    keys: &ElectionKeys<'_>,
) -> Result<tfhe::CompactCiphertextListExpander, Error> {
    let _ = (ctx, leaf, payload_hash, ct, shape, keys);
    todo!("#23")
}
