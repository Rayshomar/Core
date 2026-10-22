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

use tfhe::conformance::ParameterSetConformant;
use tfhe::integer::ciphertext::IntegerProvenCompactCiphertextListConformanceParams;
use tfhe::safe_serialization::{DeserializationConfig, SerializationConfig};
use tfhe::shortint::parameters::{
    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use tfhe::{ConfigBuilder, FheTypes};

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
        match self {
            Self::V1 => {
                ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
                    .use_dedicated_compact_public_key_parameters((
                        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    ))
                    .build()
            }
        }
    }

    /// Conformance parameters of a proven list under these parameters and `crs` ([DF-03]).
    fn list_conformance(
        self,
        crs: &CompactPkeCrs,
    ) -> IntegerProvenCompactCiphertextListConformanceParams {
        match self {
            Self::V1 => {
                IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    crs,
                )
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
/// benchmarks (#41); until then this cap admits, e.g., 64 candidates with 16-bit entries.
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
    ///
    /// A CRS grows by about 1,150 bytes per block and a ballot by about 20 bytes per block
    /// (12 bytes with `Bool` entries). No limit is below 1 MiB: serde preallocates up to 1 MiB
    /// for a sequence whose length the bytes claim, so a lower limit would not bound a reader's
    /// largest allocation. [`read_ballot`] refuses input over its shape's limit, and
    /// [`ObjectKind::Ballot`]'s 1 MiB bounds what [`safe_serialize`] writes, including test
    /// ballots split into several proven lists of about 18.7 kB each. Limits for the DSK shares
    /// and the cipher tally come with their formats (#39, #24).
    pub fn size_limit(self) -> u64 {
        match self {
            Self::Ek => 1 << 20,
            Self::Evk => 256 << 20,
            Self::Crs => 4608 << 10,
            Self::Ballot => 1 << 20,
        }
    }
}

/// Size limit of a ballot of `blocks` blocks (see [`ObjectKind::size_limit`]).
fn ballot_size_limit(blocks: usize) -> u64 {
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
    let mut bytes = Vec::new();
    SerializationConfig::new(T::KIND.size_limit())
        .serialize_into(obj, &mut bytes)
        .map_err(|_| Error::Serialization)?;
    Ok(bytes)
}

/// Reads an object written by [`safe_serialize`], refusing bytes over the kind's size limit
/// before parsing ([DF-01], [DF-02], [SM-04]). Never panics, and never allocates more than the
/// limit, whatever the input.
pub fn safe_deserialize<T: SafeDeserialize>(bytes: &[u8]) -> Result<T, Error> {
    read(bytes, T::KIND.size_limit())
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
    let blocks = shape.blocks(params)?;
    let list: ProvenCompactCiphertextList = read(bytes, ballot_size_limit(blocks))?;
    // Packed lists carry two blocks per LWE ciphertext, in its message and carry bits. A shape
    // the CRS cannot prove in one list is refused, as conformance alone admits several lists.
    let one_list = blocks.div_ceil(2) <= crs.max_num_messages().0;
    let kinds = list.len() == shape.0.len()
        && (shape.0.iter().enumerate()).all(|(i, e)| list.get_kind_of(i) == e.fhe_type());
    if !(one_list && kinds && list.is_conformant(&params.list_conformance(crs))) {
        return Err(Error::NotConformant);
    }
    Ok(list)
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

/// Verifies a ballot as Core-API and verifiers do (ballot submission §5 steps 2–3): checks
/// `keccak256(ct) == payload_hash`, reads it with [`read_ballot`], verifies its proof against
/// the metadata rebuilt from `ctx.chain_id`, `ctx.bbsc_address` and `leaf` ([SM-03]), and expands
/// it in the sanitizing mode with the casting key of `keys.evk`, so the entries come out under
/// the compute parameters ([BT-09]). Returns the expanded entries, one per entry of `shape`, of
/// its kinds ([DF-03]).
///
/// `leaf` is the eligibility leaf the ballot was submitted under, from the chain; `keys` are the
/// election's EK, EvK and CRS, whose hashes the caller has checked against `ctx`. Whichever
/// `ZkComputeLoad` the prover chose, the proof verifies the same way.
///
/// **Threads:** TFHE-rs expands with the calling thread's server key. This function sets
/// `keys.evk` as that key for the expansion only (a reference-counted clone, not a copy) and
/// restores the thread's previous key afterwards, also on panic, so it can run on any thread of
/// a blocking pool, whatever key that thread holds. It never expands without the casting key.
///
/// **Rejection reasons** (**Proposed** names of `rejected(reason)`, ballot submission §5), in the
/// order checked:
/// - [`Error::NoCastingKey`]: `keys.evk` has no casting key. A setup error of the caller, not a
///   reason to reject the ballot.
/// - [`Error::PayloadHashMismatch`]: `ct` is not the payload the chain recorded.
/// - [`Error::InvalidShape`]: `shape` is not a valid shape, also a setup error.
/// - [`Error::TooLarge`], [`Error::Malformed`], [`Error::NotConformant`]: from [`read_ballot`].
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
    use tfhe::prelude::CiphertextList;

    // Without it, TFHE-rs would expand without casting, skipping the block checks ([BT-09]).
    if !keys.evk.has_cpk_key_switching_key_material() {
        return Err(Error::NoCastingKey);
    }
    if alloy_primitives::keccak256(ct) != payload_hash {
        return Err(Error::PayloadHashMismatch);
    }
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

    /// An EK of `config`; no EvK, which these tests do not need.
    fn new_ek(config: tfhe::Config) -> CompactPublicKey {
        CompactPublicKey::new(&ClientKey::generate(config))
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

        let other =
            ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
                .use_dedicated_compact_public_key_parameters((
                    V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
                    V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
                ))
                .build();
        let other_crs = CompactPkeCrs::from_config(other, 24).expect("CRS");
        let ct = ballot(&new_ek(other), &other_crs, shape.0.clone());
        assert_eq!(read(&ct).err(), Some(Error::NotConformant));
    }
}
