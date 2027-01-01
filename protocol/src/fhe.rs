//! TFHE parameters, ballot shapes, safe (de)serialization of TFHE objects and ballot proof
//! verification: `docs/protocols/data-formats.md` §2 ([DF-01]–[DF-04], [DF-23], [DF-24],
//! [SM-04]), `docs/protocols/ballot-types.md` §1 ([BT-03], [BT-09]),
//! `docs/protocols/ballot-submission.md` §1 and §5 ([SM-03], [BS-25]),
//! `docs/protocols/key-generation.md` §1 (`tfhe_params`, `crs_max_bits`).
//!
//! The default `client` feature builds for wasm32. `server` adds [`verify_ballot`], which expands
//! ballots homomorphically and is native only. `test-keys` adds [`test_keys`]. The recovered
//! development client key reader is available only with native `insecure-dev`.
//!
//! Untrusted bytes are read only through [`read_ek`], [`read_evk`], [`read_crs`] and
//! [`read_ballot`], which check the size limit, the election's hash or shape, and conformance;
//! never with raw `bincode` ([DF-04]). This is the only module that may call
//! `tfhe::safe_serialization` (`clippy.toml`).
// The readers and writers of the workspace; `clippy.toml` bans these items everywhere else.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tfhe::named::Named;
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad, ZkPkeV2SupportedHashConfig};
use tfhe::{CompactPublicKey, ProvenCompactCiphertextList, ServerKey, Unversionize, Versionize};

use tfhe::conformance::ParameterSetConformant;
use tfhe::integer::ciphertext::{
    IntegerCiphertext, IntegerProvenCompactCiphertextListConformanceParams,
};
use tfhe::safe_serialization::{DeserializationConfig, SerializationConfig};
use tfhe::shortint::ciphertext::NoiseLevel;
use tfhe::shortint::parameters::v1_8::{
    V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
    V1_8_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
};
use tfhe::shortint::parameters::{
    ClassicPBSParameters, CompactPublicKeyEncryptionParameters, LweCiphertextCount,
    ShortintKeySwitchingParameters,
};
use tfhe::{ConfigBuilder, FheTypes};

use crate::encoding::{Address, B256, U256};

#[cfg(all(feature = "server", not(feature = "test-keys")))]
mod fixtures;
#[cfg(all(feature = "server", feature = "test-keys"))]
use self::test_keys::fixtures;
#[cfg(feature = "server")]
pub(crate) mod reference;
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
    /// ([DF-01], [DF-04]); or ballot bytes that are not the canonical form of their list
    /// ([DF-24]).
    Malformed,
    /// An object that does not conform to the parameter set: a ballot to the parameters, the
    /// CRS, the shape (the number and kinds of entries) or the proof setting ([DF-03],
    /// [BS-25]); an EK, EvK or CRS to `tfhe_params` and, for the CRS, the shape ([DF-23]).
    NotConformant,
    /// `keccak256(ct)` differs from the `payload_hash` (ballot submission §5).
    PayloadHashMismatch,
    /// The keccak256 of EK, EvK or CRS bytes differs from the hash in the [`ElectionContext`],
    /// checked before parsing ([DF-23]).
    HashMismatch,
    /// The ZK proof does not verify against the CRS, the EK and the rebuilt metadata ([SM-03]).
    ProofRejected,
    /// Encryption and proof generation failed while building a packed ballot.
    ProofGeneration,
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
            Self::NotConformant => "TFHE object not conformant to the election's parameters",
            Self::PayloadHashMismatch => "payload hash mismatch",
            Self::HashMismatch => "TFHE object hash mismatch",
            Self::ProofRejected => "ballot proof rejected",
            Self::ProofGeneration => "ballot encryption or proof generation failed",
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
    /// TFHE-rs 1.8's sets: compute `V1_8_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, compact
    /// public key `V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2`
    /// (dimension 2,048, TUniform(17), ZK v2), casting
    /// `V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2`
    /// (src/Design.md §12). Named by version, not by TFHE-rs's unversioned aliases, which each
    /// release points to its newest sets (review M1-4-05).
    ///
    /// Ballots are proven with `ZkComputeLoad::Verify` (BA-09 point 1) and TFHE-rs 1.8.1's PKEv2
    /// hash configuration `V0_8_0`; the readers refuse any other setting ([BS-25]).
    V1,
}

impl TfheParams {
    /// The identifier recorded on the BBSC (`ElectionConfig.tfheParams`).
    /// **Proposed** text form: the compute set's name, then `/vN` for the triple of sets under
    /// the pinned TFHE-rs version, which the BBSC records next to it (data formats §1).
    pub fn id(self) -> &'static str {
        match self {
            Self::V1 => "message_2_carry_2_ks_pbs_tuniform_2m128/v1",
        }
    }

    /// The parameter set with identifier `id`; [`Error::UnknownParams`] for any other.
    pub fn from_id(id: &str) -> Result<Self, Error> {
        [Self::V1]
            .into_iter()
            .find(|p| p.id() == id)
            .ok_or(Error::UnknownParams)
    }

    /// The TFHE-rs configuration: compute parameters, with the dedicated compact-public-key and
    /// casting parameters.
    pub fn config(self) -> tfhe::Config {
        ConfigBuilder::with_custom_parameters(self.compute())
            .use_dedicated_compact_public_key_parameters((self.pke(), self.casting()))
            .build()
    }

    /// Compute parameters.
    fn compute(self) -> ClassicPBSParameters {
        match self {
            Self::V1 => V1_8_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        }
    }

    /// Compact-public-key parameters, the EK's and the ballots'.
    fn pke(self) -> CompactPublicKeyEncryptionParameters {
        match self {
            Self::V1 => V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
        }
    }

    /// Casting parameters, from the compact-public-key to the compute parameters.
    fn casting(self) -> ShortintKeySwitchingParameters {
        match self {
            Self::V1 => {
                V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2
            }
        }
    }

    /// Conformance parameters of a proven list under these parameters and `crs`, with the proof
    /// setting of [`TfheParams::V1`] ([DF-03], [BS-25]).
    fn list_conformance(
        self,
        crs: &CompactPkeCrs,
    ) -> IntegerProvenCompactCiphertextListConformanceParams {
        match self {
            Self::V1 => {
                IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                    self.pke(),
                    crs,
                )
                .forbid_compute_load(ZkComputeLoad::Proof)
                .forbid_hash_config(ZkPkeV2SupportedHashConfig::V0_4_0)
                .forbid_hash_config(ZkPkeV2SupportedHashConfig::V0_7_0)
            }
        }
    }

    /// Message bits per block.
    fn message_bits(self) -> u16 {
        match self {
            Self::V1 => 2,
        }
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

impl EntryKind {
    /// The TFHE-rs type of the entry; `None` for a width TFHE-rs has no type for.
    fn fhe_type(self) -> Option<FheTypes> {
        Some(match self {
            Self::Bool => FheTypes::Bool,
            Self::Uint(2) => FheTypes::Uint2,
            Self::Uint(4) => FheTypes::Uint4,
            Self::Uint(6) => FheTypes::Uint6,
            Self::Uint(8) => FheTypes::Uint8,
            Self::Uint(10) => FheTypes::Uint10,
            Self::Uint(12) => FheTypes::Uint12,
            Self::Uint(14) => FheTypes::Uint14,
            Self::Uint(16) => FheTypes::Uint16,
            Self::Uint(24) => FheTypes::Uint24,
            Self::Uint(32) => FheTypes::Uint32,
            Self::Uint(40) => FheTypes::Uint40,
            Self::Uint(48) => FheTypes::Uint48,
            Self::Uint(56) => FheTypes::Uint56,
            Self::Uint(64) => FheTypes::Uint64,
            Self::Uint(_) => return None,
        })
    }
}

/// The number and kinds of entries a ballot type declares for its parameters ([BT-03]); each
/// ballot type builds it (#24).
///
/// A valid shape has 1 to [`MAX_BALLOT_BLOCKS`] blocks, and each integer entry is a whole number
/// of blocks with a width TFHE-rs has an `FheUint` type for, up to 64 bits: 2–16 bits in steps
/// of 2, then 24–64 bits in steps of 8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotShape(pub Vec<EntryKind>);

impl BallotShape {
    /// Number of blocks of a ballot of this shape; [`Error::InvalidShape`] for an invalid shape.
    fn blocks(&self, params: TfheParams) -> Result<usize, Error> {
        let bits = params.message_bits();
        let blocks = self
            .0
            .iter()
            .map(|e| match *e {
                EntryKind::Bool => Ok(1),
                EntryKind::Uint(b) if b % bits == 0 && e.fhe_type().is_some() => {
                    Ok(usize::from(b / bits))
                }
                EntryKind::Uint(_) => Err(Error::InvalidShape),
            })
            .sum::<Result<usize, Error>>()?;
        if blocks == 0 || blocks > MAX_BALLOT_BLOCKS {
            return Err(Error::InvalidShape);
        }
        Ok(blocks)
    }
}

/// Largest number of blocks of a ballot shape; it bounds the CRS and ballot size limits
/// ([DF-02]). **Proposed:** the ballot-size limits of BA-09 point 2 and [BS-21] come from
/// benchmarks (#66); until then this cap admits, e.g., 64 candidates with 16-bit entries.
pub const MAX_BALLOT_BLOCKS: usize = 512;

/// `crs_max_bits` for ballots of `shape` (key generation §1): enough plaintext bits for every
/// block of the shape in one proven list. [`Error::InvalidShape`] for an empty or
/// non-block-aligned shape, or one over [`MAX_BALLOT_BLOCKS`].
pub fn crs_max_bits(params: TfheParams, shape: &BallotShape) -> Result<usize, Error> {
    Ok(shape.blocks(params)? * usize::from(params.message_bits()))
}

/// Kind of TFHE object read from outside, each with its size limit ([DF-02]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// The full local client key, serialized by the development dealer.
    ClientKey,
    /// EK, a `CompactPublicKey`.
    Ek,
    /// EvK, a `ServerKey` with its casting key.
    Evk,
    /// CRS, a `CompactPkeCrs`.
    Crs,
    /// Ballot, a `ProvenCompactCiphertextList`.
    Ballot,
    /// One `FheBool` or `FheUint` of the tally computation: a stage of `ballot::tally::tally_v1`
    /// or a cipher tally entry (ADR-0071 point 9).
    Ciphertext,
}

impl ObjectKind {
    /// Largest accepted serialized size in bytes; larger input is refused before parsing
    /// ([DF-02]).
    ///
    /// Serialized sizes measured with [`TfheParams::V1`] and TFHE-rs 1.8.1 (they do not depend on
    /// the key or the plaintexts), and the limits set from them:
    ///
    /// | Kind | Measured | Limit | Margin |
    /// |---|---|---|---|
    /// | EK | 33,018 | 1 MiB | floor |
    /// | EvK (with casting key) | 240,838,576 | 256 MiB | +11% |
    /// | CRS, 2 to 4 bits | 3,394,024 | | |
    /// | CRS, 1024 bits ([`MAX_BALLOT_BLOCKS`]) | 3,981,544 | 4.5 MiB | +18% |
    /// | Ballot, 1 block | 18,674 | 20 KiB + 32 bytes per block, in [`read_ballot`] | +10% |
    /// | Ballot, 512 `Uint(2)` entries | 28,890 | | +28% |
    /// | Ballot, any | | 1 MiB | floor |
    /// | Ciphertext, `FheBool` | 16,593 | 1 MiB | floor |
    /// | Ciphertext, `FheUint64`, the largest tally entry | 528,101 | 1 MiB | +99% |
    ///
    /// A CRS grows by about 1,150 bytes per block and a ballot by about 20 bytes per block
    /// (12 bytes with `Bool` entries). No limit is below 1 MiB: serde preallocates up to 1 MiB
    /// for a sequence whose length the bytes claim, so a lower limit would not bound a reader's
    /// largest allocation. [`read_ballot`] refuses input over its shape's limit, and
    /// [`ObjectKind::Ballot`]'s 1 MiB bounds what [`safe_serialize`] writes, including test
    /// ballots split into several proven lists of about 18.7 kB each. A ciphertext grows by
    /// about 16,500 bytes per block, so the widest tally entry (*W* = 64, 32 blocks) stays
    /// under the floor. The development dealer's client key uses the 1 MiB floor.
    pub fn size_limit(self) -> u64 {
        match self {
            Self::ClientKey => 1 << 20,
            Self::Ek => 1 << 20,
            Self::Evk => 256 << 20,
            Self::Crs => 4608 << 10,
            Self::Ballot => 1 << 20,
            Self::Ciphertext => 1 << 20,
        }
    }
}

/// Provisional decoded byte limit for this parameter set and ballot shape, shared by intake
/// and [`read_ballot`] ([BS-21], [DF-02]). See [`ObjectKind::size_limit`] for measurements.
pub fn ballot_size_limit(params: TfheParams, shape: &BallotShape) -> Result<u64, Error> {
    Ok(ballot_limit_for_blocks(shape.blocks(params)?))
}

fn ballot_limit_for_blocks(blocks: usize) -> u64 {
    (20 << 10) + 32 * blocks as u64
}

/// Start of every safe-serialization header TFHE-rs 1.8.1 writes: `header_version` "0.5" as a
/// `u64` length and its bytes, then the `Versioned` mode (`u32` 0). TFHE-rs also reads the
/// unversioned mode, which [DF-01] excludes, so the readers check this prefix first.
const VERSIONED_PREFIX: [u8; 15] = [3, 0, 0, 0, 0, 0, 0, 0, b'0', b'.', b'5', 0, 0, 0, 0];

/// Reads one `T` that fills `bytes` exactly, within `limit` ([DF-02]).
fn read<T: DeserializeOwned + Unversionize + Named>(bytes: &[u8], limit: u64) -> Result<T, Error> {
    if bytes.len() as u64 > limit {
        return Err(Error::TooLarge);
    }
    if !bytes.starts_with(&VERSIONED_PREFIX) {
        return Err(Error::Malformed);
    }
    let mut rest = bytes;
    let obj = DeserializationConfig::new(limit)
        .disable_conformance()
        .deserialize_from(&mut rest)
        .map_err(|_| Error::Malformed)?;
    // Trailing bytes would give one object a second byte form ([DF-01]).
    if !rest.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(obj)
}

/// A TFHE object with its [`ObjectKind`], written with [`safe_serialize`].
pub trait TfheObject: Serialize + Versionize + Named {
    /// The object's kind.
    const KIND: ObjectKind;
}

/// A TFHE object [`safe_deserialize`] may read. Ballots are not: they are read with
/// [`read_ballot`], which also checks conformance ([DF-03]).
pub trait SafeDeserialize: TfheObject + DeserializeOwned + Unversionize {}

impl TfheObject for tfhe::ClientKey {
    const KIND: ObjectKind = ObjectKind::ClientKey;
}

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

impl TfheObject for tfhe::FheBool {
    const KIND: ObjectKind = ObjectKind::Ciphertext;
}

impl<Id: tfhe::FheUintId> TfheObject for tfhe::FheUint<Id>
where
    Self: Serialize + Versionize + Named,
{
    const KIND: ObjectKind = ObjectKind::Ciphertext;
}

/// The canonical bytes of `obj`: TFHE-rs safe serialization with its versioned header, within
/// the kind's size limit ([DF-01]).
pub fn safe_serialize<T: TfheObject>(obj: &T) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    SerializationConfig::new(T::KIND.size_limit())
        .serialize_into(obj, &mut bytes)
        .map_err(|_| Error::Serialization)?;
    Ok(bytes)
}

/// Reads an object written by [`safe_serialize`], refusing bytes over the kind's size limit
/// before parsing ([DF-01], [DF-02], [SM-04]). Neither the election's hash nor conformance is
/// checked: an election's EK, EvK and CRS are read with [`read_ek`], [`read_evk`] and
/// [`read_crs`].
///
/// The limit bounds the bytes read. For the EK and the CRS, the reader was also observed not to
/// panic or allocate more than the limit on hostile input (review M1-4). Not for the EvK: TFHE-rs
/// allocates its Fourier-domain bootstrapping keys from sizes in the bytes before reading them,
/// so a few changed bytes allocate gigabytes, abort the process or panic (review M1-4-02, and
/// TFHE-rs's own warning on `DeserializationConfig::deserialize_from`). EvK bytes are parsed only
/// after their hash is checked, by [`read_evk`].
pub fn safe_deserialize<T: SafeDeserialize>(bytes: &[u8]) -> Result<T, Error> {
    read(bytes, T::KIND.size_limit())
}

/// Reads the development dealer's client key after its envelope has been authenticated.
/// Checks the version, size, compute parameters and decryption key dimension before returning
/// the integer key used for tally entries ([DF-01], [DF-02], [KG-14]).
#[cfg(all(feature = "insecure-dev", not(target_arch = "wasm32")))]
pub fn read_development_client_key(
    params: TfheParams,
    bytes: &[u8],
) -> Result<tfhe::integer::ClientKey, Error> {
    let expected = params.compute().into();
    // TFHE's key reader or key view can panic on structurally invalid key material.
    std::panic::catch_unwind(|| {
        let client: tfhe::ClientKey = read(bytes, ObjectKind::ClientKey.size_limit())?;
        if client.computation_parameters() != expected {
            return Err(Error::NotConformant);
        }
        let (integer, ..) = client.into_raw_parts();
        let key = integer.into_raw_parts();
        if key.encryption_key().lwe_dimension() != key.parameters().encryption_lwe_dimension() {
            return Err(Error::NotConformant);
        }
        Ok(tfhe::integer::ClientKey::from_raw_parts(key))
    })
    .map_err(|_| Error::Malformed)?
}

/// Reads `T` within its kind's size limit, after checking `keccak256(bytes) == hash`, and checks
/// it for conformance to `conformance` ([DF-02], [DF-23]).
fn read_checked<T: SafeDeserialize + ParameterSetConformant>(
    bytes: &[u8],
    hash: B256,
    conformance: &T::ParameterSet,
) -> Result<T, Error> {
    if bytes.len() as u64 > T::KIND.size_limit() {
        return Err(Error::TooLarge);
    }
    if alloy_primitives::keccak256(bytes) != hash {
        return Err(Error::HashMismatch);
    }
    let obj: T = read(bytes, T::KIND.size_limit())?;
    if !obj.is_conformant(conformance) {
        return Err(Error::NotConformant);
    }
    Ok(obj)
}

/// Reads the election's EK ([DF-23]): checks `keccak256(bytes) == ctx.ek_hash` before parsing,
/// then that the key's stored parameters are exactly the compact-public-key parameters of
/// `ctx.tfhe_params`. TFHE-rs encrypts and proves with the EK's own stored parameters, so an EK
/// with, e.g., zero encryption noise is refused here (review M1-4-03).
pub fn read_ek(ctx: &ElectionContext, bytes: &[u8]) -> Result<CompactPublicKey, Error> {
    read_checked(bytes, ctx.ek_hash, &ctx.tfhe_params.pke())
}

/// Reads the election's EvK ([DF-23]): checks `keccak256(bytes) == ctx.evk_hash` **before
/// parsing**, as hostile EvK bytes can make TFHE-rs's reader allocate without bound, abort or
/// panic (see [`safe_deserialize`]); then conformance of the server key and its casting key to
/// `ctx.tfhe_params`.
pub fn read_evk(ctx: &ElectionContext, bytes: &[u8]) -> Result<ServerKey, Error> {
    let params = ctx.tfhe_params;
    // TFHE-rs names this type only as the associated type of its conformance impl.
    let conformance: <ServerKey as ParameterSetConformant>::ParameterSet = params.config().into();
    read_checked(bytes, ctx.evk_hash, &conformance)
}

/// Reads the election's CRS ([DF-23]): checks `keccak256(bytes) == ctx.crs_hash` before parsing,
/// then conformance to `ctx.tfhe_params` and to [`crs_max_bits`] of `shape`, the size key
/// generation made it with (key generation §1). [`Error::InvalidShape`] for an invalid shape.
pub fn read_crs(
    ctx: &ElectionContext,
    shape: &BallotShape,
    bytes: &[u8],
) -> Result<CompactPkeCrs, Error> {
    let params = ctx.tfhe_params;
    let pke = params.pke();
    // As `CompactPkeCrs::from_config`: messages of message and carry bits each.
    let bits_per_message = (pke.message_modulus.0 * pke.carry_modulus.0).ilog2() as usize;
    let messages = crs_max_bits(params, shape)?.div_ceil(bits_per_message);
    let conformance =
        tfhe::zk::new_compact_pke_crs_conformance_params(pke, LweCiphertextCount(messages))
            .map_err(|_| Error::InvalidShape)?;
    read_checked(bytes, ctx.crs_hash, &conformance)
}

/// Reads a ballot with the size limit and conformance to `params`, `crs` and `shape`: one proven
/// list whose entries have exactly the number and kinds of `shape`, which the CRS covers, proven
/// with the proof setting of `params` ([DF-02], [DF-03], [BS-25]). Only the canonical bytes of
/// the list are accepted ([DF-24]). The proof is not verified here.
pub fn read_ballot(
    params: TfheParams,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    bytes: &[u8],
) -> Result<ProvenCompactCiphertextList, Error> {
    let blocks = shape.blocks(params)?;
    let list: ProvenCompactCiphertextList = read(bytes, ballot_limit_for_blocks(blocks))?;
    // Packed lists carry two blocks per LWE ciphertext, in its message and carry bits. A shape
    // the CRS cannot prove in one list is refused, as conformance alone admits several lists.
    let one_list = blocks.div_ceil(2) <= crs.max_num_messages().0;
    // Conformance first: TFHE-rs maps an entry's kind with the logarithm of the list's own
    // message modulus, which panics on 0 (review M1-4-01).
    if !(one_list && list.is_conformant(&params.list_conformance(crs))) {
        return Err(Error::NotConformant);
    }
    let kinds = list.len() == shape.0.len()
        && (shape.0.iter().enumerate()).all(|(i, e)| list.get_kind_of(i) == e.fhe_type());
    if !kinds {
        return Err(Error::NotConformant);
    }
    // TFHE-rs upgrades older version tags on read, so other bytes can decode to the same list;
    // one ballot would then have several payload hashes (review M1-4-04).
    if safe_serialize(&list).ok().as_deref() != Some(bytes) {
        return Err(Error::Malformed);
    }
    Ok(list)
}

/// Reads one entry of a cipher tally (`ballot::tally::tally_v1`, data formats §2): an
/// `FheUint<W>` written with [`safe_serialize`], within [`ObjectKind::Ciphertext`]'s size limit
/// and conformant to the compute parameters of `ctx.tfhe_params` and to `W = ctx.tally_width`
/// ([DF-01], [DF-02], [DF-25]). Tally blocks have empty carries and bounded noise. They can have
/// different degrees after homomorphic operations or zero noise with a trivial LWE mask.
/// [`Error::NotConformant`] also when `Id` is not `ctx.tally_width` bits wide.
pub fn read_tally_entry<Id: tfhe::FheUintId>(
    ctx: &ElectionContext,
    bytes: &[u8],
) -> Result<tfhe::FheUint<Id>, Error>
where
    tfhe::FheUint<Id>: DeserializeOwned + Unversionize + Named,
{
    if tfhe::FheUint::<Id>::num_bits() != usize::from(ctx.tally_width) {
        return Err(Error::NotConformant);
    }
    let entry: tfhe::FheUint<Id> = read(bytes, ObjectKind::Ciphertext.size_limit())?;
    let (radix, id, tag, metadata) = entry.into_raw_parts();
    let compute = ctx.tfhe_params.compute();
    let expected = compute.to_shortint_conformance_param();
    let blocks = radix.blocks();
    if blocks.len() != Id::num_blocks(expected.message_modulus)
        || !blocks.iter().all(|block| {
            let noise = block.noise_level();
            block.degree.get() <= expected.degree.get()
                && compute.max_noise_level.validate(noise).is_ok()
                && block.is_conformant(&tfhe::shortint::parameters::CiphertextConformanceParams {
                    degree: block.degree,
                    noise_level: noise,
                    ..expected
                })
                && (noise != NoiseLevel::ZERO || block.is_trivial())
        })
    {
        return Err(Error::NotConformant);
    }
    Ok(tfhe::FheUint::from_raw_parts(radix, id, tag, metadata))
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

/// The public keys a ballot is verified and expanded with, read with [`read_ek`], [`read_evk`]
/// and [`read_crs`].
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

/// Verifies a ballot as Core-API and verifiers do (ballot submission §5 steps 2–3): checks
/// `keccak256(ct) == payload_hash`, reads it with [`read_ballot`], verifies its proof against
/// the metadata rebuilt from `ctx.chain_id`, `ctx.bbsc_address` and `leaf` ([SM-03]), and expands
/// it in the sanitizing mode with the casting key of `keys.evk`, so the entries come out under
/// the compute parameters ([BT-09]). Returns the expanded entries, one per entry of `shape`, of
/// its kinds ([DF-03]).
///
/// `leaf` is the eligibility leaf the ballot was submitted under, from the chain; `keys` are the
/// election's EK, EvK and CRS, read with [`read_ek`], [`read_evk`] and [`read_crs`]. Only proofs
/// made with the proof setting of `ctx.tfhe_params` are accepted ([BS-25]).
///
/// **Threads:** TFHE-rs expands with the calling thread's server key. This function sets
/// `keys.evk` as that key for the expansion only (a reference-counted clone, not a copy) and
/// restores the thread's previous key afterwards, also on panic, so it can run on any thread of
/// a blocking pool, whatever key that thread holds. It never expands without the casting key.
///
/// **Not the canonical computation** (review M1-4-08): the expansion runs on the caller's rayon
/// pool with `keys.evk` as given, not under all the conditions of ADR-0071 points 2–5
/// (deterministic PBS, one-thread pools). The returned entries serve the verification decision
/// only; their bytes may differ between machines, and no tally takes them. The canonical tally
/// `ballot::tally::tally_v1` starts from the counted ballots' bytes instead and re-expands each
/// one with this function's reading and expansion code, in a one-thread pool with the
/// deterministic-PBS key ([BT-06], ADR-0071 point 1). The decision to count a ballot stays here.
///
/// **Panics:** none known on hostile ballots (the readers' sweeps in the tests and review M1-4).
/// Callers that run it on untrusted ballots still catch unwinding panics and reject the ballot,
/// as defence in depth (#41).
///
/// **Rejection reasons** (**Proposed** names of `rejected(reason)`, ballot submission §5), in the
/// order checked:
/// - [`Error::NoCastingKey`]: `keys.evk` has no casting key. A setup error of the caller, not a
///   reason to reject the ballot.
/// - [`Error::PayloadHashMismatch`]: `ct` is not the payload the chain recorded.
/// - [`Error::InvalidShape`]: `shape` is not a valid shape, also a setup error.
/// - [`Error::TooLarge`], [`Error::Malformed`], [`Error::NotConformant`]: from [`read_ballot`],
///   including a proof made with another proof setting ([BS-25]).
/// - [`Error::ProofRejected`]: the proof does not verify for this chain, BBSC and leaf, EK and
///   CRS, or the expansion fails.
#[cfg(feature = "server")]
pub fn verify_ballot(
    ctx: &ElectionContext,
    leaf: B256,
    payload_hash: B256,
    ct: &[u8],
    shape: &BallotShape,
    keys: &ElectionKeys<'_>,
) -> Result<tfhe::CompactCiphertextListExpander, Error> {
    // Without it, TFHE-rs would try to sanitize the uncast blocks with the PBS key and fail;
    // this check makes that a clear setup error ([BT-09]).
    if !keys.evk.has_cpk_key_switching_key_material() {
        return Err(Error::NoCastingKey);
    }
    if alloy_primitives::keccak256(ct) != payload_hash {
        return Err(Error::PayloadHashMismatch);
    }
    expand_ballot(ctx, leaf, ct, shape, keys)
}

/// The reading, proof verification and expansion of [`verify_ballot`], after its casting-key and
/// payload-hash checks; shared with the canonical tally, which re-expands every counted ballot
/// (ADR-0071 point 1). `keys.evk` must have its casting key.
#[cfg(feature = "server")]
pub(crate) fn expand_ballot(
    ctx: &ElectionContext,
    leaf: B256,
    ct: &[u8],
    shape: &BallotShape,
    keys: &ElectionKeys<'_>,
) -> Result<tfhe::CompactCiphertextListExpander, Error> {
    use tfhe::prelude::CiphertextList;

    let list = read_ballot(ctx.tfhe_params, keys.crs, shape, ct)?;
    // From the context and the submitting leaf, never from the payload ([SM-03]).
    let metadata = crate::encoding::ballot_metadata(ctx.chain_id, ctx.bbsc_address, leaf);
    let expanded = tfhe::with_server_key_as_context(keys.evk.clone(), || {
        list.verify_and_expand(keys.crs, keys.ek, &metadata)
    })
    .map_err(|_| Error::ProofRejected)?;
    let kinds = expanded.len() == shape.0.len()
        && (shape.0.iter().enumerate()).all(|(i, e)| expanded.get_kind_of(i) == e.fhe_type());
    if !kinds {
        return Err(Error::NotConformant);
    }
    Ok(expanded)
}

#[cfg(all(test, feature = "test-keys"))]
mod tests {
    use tfhe::shortint::parameters::v1_8::{
        V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
        V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
    };
    use tfhe::{ClientKey, CompactPublicKey};

    use super::EntryKind::{Bool, Uint};
    use super::*;

    const PARAMS: TfheParams = TfheParams::V1;

    /// An EK of `config`, without the EvK most tests do not need.
    fn new_ek(config: tfhe::Config) -> CompactPublicKey {
        CompactPublicKey::new(&ClientKey::generate(config))
    }

    /// Another parameter set: TFHE-rs 1.8's ZK v1 compact-public-key parameters, of dimension
    /// 1,024 instead of 2,048.
    fn other_config() -> tfhe::Config {
        ConfigBuilder::with_custom_parameters(PARAMS.compute())
            .use_dedicated_compact_public_key_parameters((
                V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
                V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
            ))
            .build()
    }

    /// An election context under [`PARAMS`]; tests set the hashes they check.
    fn context() -> ElectionContext {
        ElectionContext {
            chain_id: U256::from(31337),
            bbsc_address: Address::repeat_byte(0xbb),
            attempt: 1,
            ballot_type: "single_choice/v1".into(),
            params_hash: B256::repeat_byte(1),
            ek_hash: B256::ZERO,
            crs_hash: B256::ZERO,
            evk_hash: B256::ZERO,
            tfhe_params: PARAMS,
            revote_policy: 2,
            storage_strategy: 1,
            tally_width: 16,
        }
    }

    fn ballot(ek: &CompactPublicKey, crs: &CompactPkeCrs, entries: Vec<EntryKind>) -> Vec<u8> {
        let values = vec![1; entries.len()];
        let list = test_keys::ballot(ek, crs, &BallotShape(entries), &values, b"m");
        safe_serialize(&list).expect("serialize")
    }

    /// [DF-02] The limits admit the largest objects: the EK, and a CRS and a ballot of
    /// [`MAX_BALLOT_BLOCKS`] blocks of the largest entry encoding. The EvK is checked by the
    /// `fhe_objects` round trip.
    #[test]
    fn limits_admit_the_largest_objects() {
        let ek = new_ek(PARAMS.config());
        assert!(safe_serialize(&ek).expect("EK").len() as u64 <= ObjectKind::Ek.size_limit());
        let shape = BallotShape(vec![Uint(2); MAX_BALLOT_BLOCKS]);
        let crs = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"));
        let crs_bytes = safe_serialize(&crs).expect("CRS");
        assert!(crs_bytes.len() as u64 <= ObjectKind::Crs.size_limit());
        assert!(safe_deserialize::<CompactPkeCrs>(&crs_bytes).is_ok());
        let ct = ballot(&ek, &crs, shape.0.clone());
        assert!(ct.len() as u64 <= ObjectKind::Ballot.size_limit());
        assert!(read_ballot(PARAMS, &crs, &shape, &ct).is_ok());

        let mut over = shape.0;
        over.push(Bool);
        assert_eq!(
            crs_max_bits(PARAMS, &BallotShape(over)),
            Err(Error::InvalidShape)
        );
    }

    /// [DF-01], [DF-02] The ciphertext limit admits the widest cipher tally entry (*W* = 64).
    /// `read_tally_entry` reads an entry of the election's *W* and parameters, and refuses another
    /// *W*, other parameters, trailing bytes and input over the limit. Prints the measured sizes
    /// of [`ObjectKind::size_limit`].
    #[test]
    fn read_tally_entry_checks_width_and_parameters() {
        use tfhe::prelude::*;
        use tfhe::shortint::parameters::v1_8::V1_8_PARAM_MESSAGE_1_CARRY_1_KS_PBS_TUNIFORM_2M128;
        use tfhe::{FheBool, FheUint8, FheUint8Id, FheUint16Id, FheUint64};

        let client = ClientKey::generate(PARAMS.config());
        let width = |tally_width| ElectionContext {
            tally_width,
            ..context()
        };
        let entry = safe_serialize(&FheUint8::encrypt(3u8, &client)).expect("entry");
        let read = read_tally_entry::<FheUint8Id>(&width(8), &entry).expect("entry");
        let value: u8 = read.decrypt(&client);
        assert_eq!(value, 3);
        // A type other than the election's W, and an 8-bit entry read at W = 16.
        assert_eq!(
            read_tally_entry::<FheUint8Id>(&width(16), &entry).err(),
            Some(Error::NotConformant)
        );
        assert_eq!(
            read_tally_entry::<FheUint16Id>(&width(16), &entry).err(),
            Some(Error::NotConformant)
        );
        let mut trailing = entry.clone();
        trailing.push(0);
        assert_eq!(
            read_tally_entry::<FheUint8Id>(&width(8), &trailing).err(),
            Some(Error::Malformed)
        );
        let other = ClientKey::generate(ConfigBuilder::with_custom_parameters(
            V1_8_PARAM_MESSAGE_1_CARRY_1_KS_PBS_TUNIFORM_2M128,
        ));
        let other = safe_serialize(&FheUint8::encrypt(3u8, &other)).expect("entry");
        assert_eq!(
            read_tally_entry::<FheUint8Id>(&width(8), &other).err(),
            Some(Error::NotConformant)
        );

        let limit = ObjectKind::Ciphertext.size_limit();
        let wide = safe_serialize(&FheUint64::encrypt(u64::MAX, &client)).expect("W = 64");
        let bool_len = safe_serialize(&FheBool::encrypt(true, &client))
            .expect("FheBool")
            .len();
        println!(
            "FheBool {bool_len} bytes, FheUint8 {}, FheUint64 {}",
            entry.len(),
            wide.len()
        );
        assert!(wide.len() as u64 <= limit);
        assert_eq!(
            read_tally_entry::<FheUint8Id>(&width(8), &vec![0; limit as usize + 1]).err(),
            Some(Error::TooLarge)
        );
    }

    /// [DF-25] Accepts bounded tally metadata on a trivial ciphertext and rejects a
    /// nonzero LWE mask claiming zero noise or a block with a nonempty carry.
    #[test]
    fn read_tally_accepts_trivial_blocks_and_checks_their_metadata() {
        use tfhe::prelude::*;
        use tfhe::shortint::ciphertext::Degree;
        use tfhe::{FheUint2, FheUint2Id, with_server_key_as_context};

        let ctx = ElectionContext {
            tally_width: 2,
            ..context()
        };
        let client = tfhe::ClientKey::generate(PARAMS.config());
        let trivial = with_server_key_as_context(ServerKey::new(&client), || {
            FheUint2::try_encrypt_trivial(1u8).unwrap()
        });
        let bytes = safe_serialize(&trivial).unwrap();
        assert!(read_tally_entry::<FheUint2Id>(&ctx, &bytes).is_ok());

        let compute = PARAMS.compute();
        let (mut radix, id, tag, metadata) = FheUint2::encrypt(1u8, &client).into_raw_parts();
        radix.blocks_mut()[0].set_noise_level(NoiseLevel::ZERO, compute.max_noise_level);
        let bytes = safe_serialize(&FheUint2::from_raw_parts(radix, id, tag, metadata)).unwrap();
        assert_eq!(
            read_tally_entry::<FheUint2Id>(&ctx, &bytes).err(),
            Some(Error::NotConformant)
        );

        let (mut radix, id, tag, metadata) = trivial.into_raw_parts();
        radix.blocks_mut()[0].degree = Degree::new(compute.message_modulus.0);
        let bytes = safe_serialize(&FheUint2::from_raw_parts(radix, id, tag, metadata)).unwrap();
        assert_eq!(
            read_tally_entry::<FheUint2Id>(&ctx, &bytes).err(),
            Some(Error::NotConformant)
        );
    }

    /// [DF-01], [DF-03] The reader refuses trailing bytes, and a ballot of another entry count or
    /// kinds, of a shape the CRS cannot prove in one list, or under another parameter set.
    #[test]
    fn read_ballot_checks_conformance() {
        let shape = BallotShape(vec![Bool, Bool, Bool, Uint(8)]);
        let ek = new_ek(PARAMS.config());
        let crs = test_keys::crs(PARAMS, 24);
        let read = |ct: &[u8]| read_ballot(PARAMS, &crs, &shape, ct);

        let ct = ballot(&ek, &crs, shape.0.clone());
        assert!(read(&ct).is_ok());
        let mut trailing = ct.clone();
        trailing.push(0);
        assert_eq!(read(&trailing).err(), Some(Error::Malformed));

        for entries in [
            vec![Bool, Bool, Bool, Uint(8), Bool],
            vec![Bool, Bool, Uint(8)],
            vec![Uint(2), Bool, Bool, Uint(8)],
            vec![Bool; 7],
            vec![Uint(8), Bool, Bool, Bool],
        ] {
            let ct = ballot(&ek, &crs, entries.clone());
            assert_eq!(read(&ct).err(), Some(Error::NotConformant), "{entries:?}");
        }

        // A CRS for 2 blocks: the 7-block ballot does not fit it, and the same entries split
        // into several lists are over the shape's size limit.
        let small = test_keys::crs(PARAMS, 4);
        assert_eq!(
            read_ballot(PARAMS, &small, &shape, &ct).err(),
            Some(Error::NotConformant)
        );
        let split = ballot(&ek, &small, shape.0.clone());
        assert!(read_ballot(PARAMS, &small, &shape, &split).is_err());

        let other_crs = CompactPkeCrs::from_config(other_config(), 24).expect("CRS");
        let ct = ballot(&new_ek(other_config()), &other_crs, shape.0.clone());
        assert_eq!(read(&ct).err(), Some(Error::NotConformant));
    }

    /// Every offset in `bytes` (after the header) where `width` bytes hold `value` little-endian.
    fn offsets_of(bytes: &[u8], value: u64, width: usize) -> Vec<usize> {
        let pattern = &value.to_le_bytes()[..width];
        (VERSIONED_PREFIX.len()..=bytes.len() - width)
            .filter(|&i| &bytes[i..i + width] == pattern)
            .collect()
    }

    /// `bytes` with the `width` bytes at `at` set to `value` little-endian.
    fn patched(bytes: &[u8], at: usize, value: u64, width: usize) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
        out
    }

    /// [DF-03], [SM-04] (review M1-4-01) A ballot whose moduli are set to 0 or other values is
    /// refused without panicking: conformance is checked before the entry kinds, whose mapping
    /// takes the logarithm of the list's own message modulus.
    #[test]
    fn read_ballot_refuses_changed_moduli_without_panicking() {
        let shape = BallotShape(vec![Bool, Uint(8)]);
        let ek = new_ek(PARAMS.config());
        let crs = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"));
        let ct = ballot(&ek, &crs, shape.0.clone());
        let at = offsets_of(&ct, 4, 8);
        assert!(!at.is_empty(), "no modulus found");
        for i in at {
            for value in [0, 1, 3, 2050, 1 << 33] {
                let hostile = patched(&ct, i, value, 8);
                assert!(
                    read_ballot(PARAMS, &crs, &shape, &hostile).is_err(),
                    "u64 at {i} set to {value} accepted"
                );
            }
        }
    }

    /// [DF-24] (review M1-4-04) Only the canonical bytes of a ballot are accepted: lowering any
    /// version tag (or other `u32` field) from 1 to 0 gives bytes that are refused, even where
    /// TFHE-rs would upgrade them to the same ballot.
    #[test]
    fn read_ballot_refuses_older_version_tags() {
        let shape = BallotShape(vec![Bool, Uint(8)]);
        let ek = new_ek(PARAMS.config());
        let crs = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"));
        let ct = ballot(&ek, &crs, shape.0.clone());
        assert!(read_ballot(PARAMS, &crs, &shape, &ct).is_ok());
        for i in offsets_of(&ct, 1, 4) {
            let older = patched(&ct, i, 0, 4);
            assert!(
                read_ballot(PARAMS, &crs, &shape, &older).is_err(),
                "tag at {i} lowered to 0 accepted"
            );
        }
    }

    /// [BS-25] (review M1-4-06) A ballot proven with `ZkComputeLoad::Proof`, or whose proof
    /// claims an older PKEv2 hash configuration, is refused; BA-09 point 1 fixes `Verify`.
    #[test]
    fn read_ballot_refuses_other_proof_settings() {
        use ZkPkeV2SupportedHashConfig::{V0_4_0, V0_7_0, V0_8_0};

        let shape = BallotShape(vec![Bool, Uint(8)]);
        let ek = new_ek(PARAMS.config());
        let crs = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"));
        let list = ProvenCompactCiphertextList::builder(&ek)
            .push(true)
            .push(7u8)
            .build_with_proof_packed(&crs, b"m", ZkComputeLoad::Proof)
            .expect("ballot");
        let ct = safe_serialize(&list).expect("serialize");
        assert_eq!(
            read_ballot(PARAMS, &crs, &shape, &ct).err(),
            Some(Error::NotConformant)
        );

        // Edit the private field by name on a locally generated fixture. Random ciphertext
        // bytes can also contain the little-endian variant index of V0_8_0.
        let list = test_keys::ballot(&ek, &crs, &shape, &[1, 7], b"m");
        let mut fixture = serde_json::to_value(&list).expect("local fixture");
        // TFHE's tag expects bytes. JSON decodes a string as bytes and an array as a sequence.
        assert_eq!(fixture["tag"]["inner"], serde_json::json!([]));
        fixture["tag"]["inner"] = "".into();
        for config in [V0_8_0, V0_4_0, V0_7_0] {
            let mut case = fixture.clone();
            let field = case
                .pointer_mut("/inner/ct_list/proved_lists/0/1/PkeV2/hash_config")
                .expect("PKEv2 hash configuration");
            assert_eq!(*field, serde_json::json!(V0_8_0));
            *field = serde_json::json!(config);
            let changed: ProvenCompactCiphertextList =
                serde_json::from_slice(&serde_json::to_vec(&case).unwrap()).expect("local fixture");
            let ct = safe_serialize(&changed).expect("serialize");
            let result = read_ballot(PARAMS, &crs, &shape, &ct);
            if config == V0_8_0 {
                assert_eq!(ct, safe_serialize(&list).expect("original ballot"));
                assert!(result.is_ok());
            } else {
                assert_eq!(result.err(), Some(Error::NotConformant), "{config:?}");
            }
        }
    }

    /// `tfhe_params` (review M1-4-05) `V1` names TFHE-rs 1.8's versioned sets, which under the
    /// pinned TFHE-rs 1.8.1 equal the unversioned aliases the legacy prototype used
    /// (src/Design.md §12).
    #[test]
    fn v1_names_the_1_8_sets() {
        use tfhe::shortint::parameters::{
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        };
        assert_eq!(
            PARAMS.compute(),
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
        );
        assert_eq!(
            PARAMS.pke(),
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
        );
        assert_eq!(
            PARAMS.casting(),
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
        );
    }

    /// [DF-23] (review M1-4-03) The EK reader checks the hash before parsing and the key's stored
    /// parameters: an EK with zero encryption noise (TUniform(17) to TUniform(0)) or another
    /// dimension, or of another parameter set, is refused even under its own hash.
    #[test]
    fn read_ek_checks_hash_and_parameters() {
        use alloy_primitives::keccak256;
        use tfhe::core_crypto::prelude::{DynamicDistribution, LweDimension};
        use tfhe::integer::public_key::CompactPublicKey as IntegerCompactPublicKey;

        let with_hash = |bytes: &[u8]| ElectionContext {
            ek_hash: keccak256(bytes),
            ..context()
        };
        let key = new_ek(PARAMS.config());
        let ek = safe_serialize(&key).expect("EK");
        assert!(read_ek(&with_hash(&ek), &ek).is_ok());
        let mut flipped = ek.clone();
        flipped[ek.len() / 2] ^= 1;
        assert_eq!(
            read_ek(&with_hash(&ek), &flipped).err(),
            Some(Error::HashMismatch)
        );

        // Change only the stored parameters. The randomized coefficient bytes may contain
        // the same byte patterns as those fields.
        let (integer_key, tag) = key.into_raw_parts();
        let shortint_key = integer_key.into_raw_parts();
        let mut low_noise = shortint_key.clone();
        low_noise.parameters.encryption_noise_distribution = DynamicDistribution::new_t_uniform(0);
        let mut other_dimension = shortint_key;
        other_dimension.parameters.encryption_lwe_dimension = LweDimension(1024);
        for key in [low_noise, other_dimension] {
            let key = CompactPublicKey::from_raw_parts(
                IntegerCompactPublicKey::from_raw_parts(key),
                tag.clone(),
            );
            let bytes = safe_serialize(&key).expect("EK with changed parameters");
            assert_eq!(
                read_ek(&with_hash(&bytes), &bytes).err(),
                Some(Error::NotConformant)
            );
        }

        let other = safe_serialize(&new_ek(other_config())).expect("EK");
        assert_eq!(
            read_ek(&with_hash(&other), &other).err(),
            Some(Error::NotConformant)
        );
    }

    /// [DF-23] (review M1-4-02) The EvK reader checks the hash before parsing: bytes with a
    /// polynomial size that would make TFHE-rs panic are refused without being parsed. An EvK
    /// without casting key is refused for conformance, under its own hash.
    #[test]
    fn read_evk_checks_hash_before_parsing() {
        use alloy_primitives::keccak256;
        let keys = test_keys::TestKeys::generate(PARAMS, 2);
        let mut evk = safe_serialize(&keys.evk).expect("EvK");
        let ctx = ElectionContext {
            evk_hash: keccak256(&evk),
            ..context()
        };
        assert!(read_evk(&ctx, &evk).is_ok());

        let at = offsets_of(&evk, 2048, 8);
        assert!(!at.is_empty(), "no polynomial size found");
        for &i in at.iter().take(8) {
            evk[i..i + 8].copy_from_slice(&2050u64.to_le_bytes());
            assert_eq!(read_evk(&ctx, &evk).err(), Some(Error::HashMismatch));
            evk[i..i + 8].copy_from_slice(&2048u64.to_le_bytes());
        }
        drop(evk);

        let (isk, _casting, comp, decomp, ns, nsc, rr, oprf, tk, tag) = keys.evk.into_raw_parts();
        let uncast = ServerKey::from_raw_parts(isk, None, comp, decomp, ns, nsc, rr, oprf, tk, tag);
        let uncast = safe_serialize(&uncast).expect("EvK");
        let ctx = ElectionContext {
            evk_hash: keccak256(&uncast),
            ..context()
        };
        assert_eq!(read_evk(&ctx, &uncast).err(), Some(Error::NotConformant));
    }

    /// [DF-23] The CRS reader checks the hash before parsing, and the size `crs_max_bits` gives
    /// the shape: the CRS of a larger or smaller shape is refused. (A CRS of the ZK v1
    /// parameters is over the CRS size limit, so it never reaches the conformance check.)
    #[test]
    fn read_crs_checks_hash_and_size() {
        use alloy_primitives::keccak256;
        let with_hash = |bytes: &[u8]| ElectionContext {
            crs_hash: keccak256(bytes),
            ..context()
        };
        let shape = BallotShape(vec![Bool, Uint(8)]);
        let bits = crs_max_bits(PARAMS, &shape).expect("shape");
        let crs = safe_serialize(&test_keys::crs(PARAMS, bits)).expect("CRS");
        assert!(read_crs(&with_hash(&crs), &shape, &crs).is_ok());
        let mut flipped = crs.clone();
        flipped[crs.len() - 1] ^= 1;
        assert_eq!(
            read_crs(&with_hash(&crs), &shape, &flipped).err(),
            Some(Error::HashMismatch)
        );

        for other in [vec![Uint(16); 2], vec![Bool]] {
            assert_eq!(
                read_crs(&with_hash(&crs), &BallotShape(other.clone()), &crs).err(),
                Some(Error::NotConformant),
                "{other:?}"
            );
        }
        assert_eq!(
            read_crs(&with_hash(&crs), &BallotShape(vec![]), &crs).err(),
            Some(Error::InvalidShape)
        );
    }
}
