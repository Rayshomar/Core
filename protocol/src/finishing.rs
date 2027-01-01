//! Canonical v1 Finishing payloads and their Keccak commitments (Data Formats §2.1, ADR-0075).

use std::fmt;

use alloy_primitives::{B256, Bytes, U256, keccak256};
use alloy_sol_types::abi::token::{DynSeqToken, PackedSeqToken};
use alloy_sol_types::{SolType, SolValue, abi, sol_data};

use crate::ballot::SingleChoice;
use crate::ballot::single_choice::SingleChoiceResult;
use crate::encoding::BlobRef;
use crate::fhe::{self, ElectionContext, MAX_BALLOT_BLOCKS, ObjectKind, read_tally_entry};
#[cfg(feature = "server")]
use crate::{
    ballot::{
        self, Params,
        tally::{CountedBallot, tally_v1, zero_entry},
    },
    fhe::ElectionKeys,
};

const TALLY_TAG: &str = "rayshomar/tally/v1";
const PARTIAL_TAG: &str = "rayshomar/partial/v1";
const RESULT_TAG: &str = "rayshomar/result/single_choice/v1";
const ABI_WORD: usize = 32;
const STRICT_ABI: abi::AbiDecoderConfig = abi::AbiDecoderConfig::new().strict(true);

// Two head offsets and the one-word tag's length and data precede the array length.
const TALLY_ARRAY_OFFSET: usize = 4 * ABI_WORD;
// Data Formats §2.1 pins these insecure-dev/v1 limits to the dealer's share and proof formats.
const DEV_SHARE_BYTES: usize = 32;
const DEV_PROOF_LIMIT: usize = 64 * 1024;
// Three head offsets, two tag words and one length word per dynamic bytes field.
/// Maximum encoded v1 development partial size ([DF-26]).
pub const DEV_PARTIAL_LIMIT: usize = 7 * ABI_WORD
    + DEV_SHARE_BYTES.next_multiple_of(ABI_WORD)
    + DEV_PROOF_LIMIT.next_multiple_of(ABI_WORD);

type PartialPayload = (sol_data::String, sol_data::Bytes, sol_data::Bytes);
type ResultPayload = (
    sol_data::String,
    sol_data::Array<sol_data::Uint<64>>,
    sol_data::Bool,
    sol_data::Uint<64>,
);

/// A Finishing payload could not be encoded or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The payload exceeds the bound for its frozen shape or backend.
    TooLarge,
    /// The payload length or hash differs from its BlobRef ([DF-05]).
    CommitmentMismatch,
    /// The payload has the wrong tag or is not canonical ABI.
    InvalidEncoding,
    /// The tally entry count differs from the frozen shape.
    InvalidShape,
    /// A tally entry failed bounded, conformant TFHE reading ([DF-25]).
    Ciphertext(fhe::Error),
    /// This build has no partial format for the frozen backend.
    UnknownBackend,
    /// A partial field has an invalid length for its backend ([DF-26]).
    InvalidPartial,
    /// The candidate counts or blank fields disagree with the frozen parameters or count ([DF-27]).
    InvalidResult,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "Finishing payload over its size limit",
            Self::CommitmentMismatch => "Finishing payload does not match its blob reference",
            Self::InvalidEncoding => "invalid or noncanonical Finishing payload encoding",
            Self::InvalidShape => "cipher tally does not match the frozen entry count",
            Self::Ciphertext(_) => "invalid TFHE tally entry",
            Self::UnknownBackend => "unknown partial decryption backend",
            Self::InvalidPartial => "invalid partial decryption field length",
            Self::InvalidResult => "result does not match the frozen parameters or counted ballots",
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ciphertext(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(feature = "server")]
pub use crate::fhe::reference::check_tally_reference;

/// Encodes safely serialized tally entries in the supplied order ([DF-25]).
///
/// The returned hash is both the tally BlobRef hash and the tally attestation target.
pub fn encode_tally(entries: &[Bytes]) -> (Bytes, B256) {
    committed((TALLY_TAG, entries).abi_encode_params())
}

// Ballot types §1.2 defines the same widths for readers and producers.
macro_rules! at_tally_width {
    ($width:expr, $id:ident => $operation:expr, $invalid:expr) => {
        at_tally_width!(
            $width, $id => $operation, $invalid;
            2 => FheUint2Id, 4 => FheUint4Id, 6 => FheUint6Id, 8 => FheUint8Id,
            10 => FheUint10Id, 12 => FheUint12Id, 14 => FheUint14Id, 16 => FheUint16Id,
            24 => FheUint24Id, 32 => FheUint32Id, 40 => FheUint40Id, 48 => FheUint48Id,
            56 => FheUint56Id, 64 => FheUint64Id,
        )
    };
    ($width:expr, $id:ident => $operation:expr, $invalid:expr; $($bits:literal => $ty:ident),+ $(,)?) => {
        match $width {
            $($bits => { type $id = tfhe::$ty; $operation },)+
            _ => $invalid,
        }
    };
}

/// Computes and encodes a nonempty tally using the frozen width and ordered ballots
/// [BT-06] [BT-15] [DF-25].
#[cfg(feature = "server")]
pub fn compute_tally(
    context: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &ElectionKeys<'_>,
) -> Result<(Bytes, B256), ballot::Error> {
    fn entries<Id: tfhe::FheUintId>(
        context: &ElectionContext,
        params: &Params,
        ballots: &[CountedBallot<'_>],
        keys: &ElectionKeys<'_>,
    ) -> Result<(Bytes, B256), ballot::Error>
    where
        tfhe::FheUint<Id>: fhe::TfheObject,
    {
        let entries = tally_v1::<Id>(context, params, ballots, keys)?
            .iter()
            .map(|entry| fhe::safe_serialize(entry).map(Bytes::from))
            .collect::<Result<Vec<_>, _>>()
            .map_err(ballot::Error::Fhe)?;
        Ok(encode_tally(&entries))
    }

    at_tally_width!(
        context.tally_width,
        Id => entries::<Id>(context, params, ballots, keys),
        Err(ballot::Error::TallyWidth)
    )
}

/// Encodes one serialized trivial zero for each entry of the frozen shape [TD-16] [DF-25].
/// Call only after the same publication checks as for a nonempty tally.
#[cfg(feature = "server")]
pub fn zero_tally(
    context: &ElectionContext,
    entries: usize,
    evk: &tfhe::ServerKey,
) -> Result<(Bytes, B256), ballot::Error> {
    let zero = at_tally_width!(
        context.tally_width,
        Id => zero_entry::<Id>(evk),
        Err(ballot::Error::TallyWidth)
    )?;
    Ok(encode_tally(&vec![zero.into(); entries]))
}

/// Reads committed tally entries in their original order ([DF-25]).
///
/// Supply the entry count from the frozen ballot shape, including the last invalid-count
/// entry when configured. The envelope bound, BlobRef and canonical ABI are checked before
/// reading any TFHE object at the context's width and compute parameters.
pub fn decode_tally(
    bytes: &[u8],
    reference: &BlobRef,
    context: &ElectionContext,
    entries: usize,
) -> Result<Vec<Bytes>, Error> {
    let entry_limit = ObjectKind::Ciphertext.size_limit() as usize;
    check_commitment(bytes, reference, tally_payload_limit(entries)?)?;
    // Check the array head and count before decoding, bounding the number of allocated tokens
    // by the frozen shape.
    let array_offset = U256::from(TALLY_ARRAY_OFFSET).to_be_bytes::<ABI_WORD>();
    if bytes.get(ABI_WORD..2 * ABI_WORD) != Some(&array_offset) {
        return Err(Error::InvalidEncoding);
    }
    let count_word = U256::from(entries).to_be_bytes::<ABI_WORD>();
    if bytes.get(TALLY_ARRAY_OFFSET..TALLY_ARRAY_OFFSET + ABI_WORD) != Some(&count_word) {
        return Err(Error::InvalidShape);
    }
    // Borrow ciphertext fields until all ABI and TFHE checks have passed.
    let tokens = abi::decode_params_with_config::<(
        PackedSeqToken<'_>,
        DynSeqToken<PackedSeqToken<'_>>,
    )>(bytes, STRICT_ABI)
    .map_err(|_| Error::InvalidEncoding)?;
    let (tag, decoded) = &tokens;
    if tag.as_slice() != TALLY_TAG.as_bytes() {
        return Err(Error::InvalidEncoding);
    }
    if decoded.0.len() != entries {
        return Err(Error::InvalidShape);
    }
    if decoded
        .0
        .iter()
        .any(|entry| entry.as_slice().len() > entry_limit)
    {
        return Err(Error::TooLarge);
    }
    if abi::encode_params(&tokens) != bytes {
        return Err(Error::InvalidEncoding);
    }
    for entry in &decoded.0 {
        check_tally_entry(context, entry.as_slice()).map_err(Error::Ciphertext)?;
    }
    Ok(tokens
        .1
        .0
        .into_iter()
        .map(PackedSeqToken::into_bytes)
        .collect())
}

/// Maximum encoded tally size for a frozen entry count ([DF-25]).
pub fn tally_payload_limit(entries: usize) -> Result<usize, Error> {
    if !(1..=MAX_BALLOT_BLOCKS + 1).contains(&entries) {
        return Err(Error::InvalidShape);
    }
    let entry_limit = ObjectKind::Ciphertext.size_limit() as usize;
    Ok(TALLY_ARRAY_OFFSET
        + ABI_WORD
        + entries * (2 * ABI_WORD + entry_limit.next_multiple_of(ABI_WORD)))
}

fn check_tally_entry(context: &ElectionContext, bytes: &[u8]) -> Result<(), fhe::Error> {
    at_tally_width!(
        context.tally_width,
        Id => read_tally_entry::<Id>(context, bytes).map(drop),
        Err(fhe::Error::NotConformant)
    )
}

/// Encodes a backend's raw share and proof and returns their payload commitment ([DF-26]).
///
/// The signed board entry carries the session and party. The proof bytes retain their
/// backend-specific signature encoding and digest.
pub fn encode_partial(share: &[u8], proof: &[u8]) -> (Bytes, B256) {
    committed(PartialPayload::abi_encode_params(&(
        PARTIAL_TAG,
        share,
        proof,
    )))
}

/// Reads a committed partial for the frozen backend ([DF-26]).
///
/// The backend uses the party's credential and tally context to verify the returned proof.
pub fn decode_partial(
    bytes: &[u8],
    reference: &BlobRef,
    backend: &str,
) -> Result<(Bytes, Bytes), Error> {
    if backend != "insecure-dev/v1" {
        return Err(Error::UnknownBackend);
    }
    check_commitment(bytes, reference, DEV_PARTIAL_LIMIT)?;
    let (tag, share, proof) = PartialPayload::abi_decode_params_with_config(bytes, STRICT_ABI)
        .map_err(|_| Error::InvalidEncoding)?;
    if tag != PARTIAL_TAG {
        return Err(Error::InvalidEncoding);
    }
    if share.len() != DEV_SHARE_BYTES || proof.len() > DEV_PROOF_LIMIT {
        return Err(Error::InvalidPartial);
    }
    if PartialPayload::abi_encode_params(&(PARTIAL_TAG, &share, &proof)) != bytes {
        return Err(Error::InvalidEncoding);
    }
    Ok((share, proof))
}

/// Encodes a single-choice result and its attestation commitment ([DF-27]).
///
/// Counts are supplied in candidate order. The frozen parameters determine whether the
/// tally includes a blank count, which is derived from the counted-list length.
pub fn encode_single_choice_result(
    params: &SingleChoice,
    counted: u64,
    counts: &[u64],
) -> Result<(Bytes, B256), Error> {
    let result = params
        .decode(counted, counts)
        .map_err(|_| Error::InvalidResult)?;
    Ok(committed(result_bytes(&result)))
}

/// Reads a single-choice result against the frozen parameters and counted length ([DF-27]).
pub fn decode_single_choice_result(
    bytes: &[u8],
    params: &SingleChoice,
    counted: u64,
) -> Result<SingleChoiceResult, Error> {
    // Four head words, the tag's length and padded bytes, the array length and one word per count.
    let limit = (6 + usize::from(params.params().candidates)) * ABI_WORD
        + RESULT_TAG.len().next_multiple_of(ABI_WORD);
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    let (tag, counts, has_blanks, blanks) =
        ResultPayload::abi_decode_params_with_config(bytes, STRICT_ABI)
            .map_err(|_| Error::InvalidEncoding)?;
    if tag != RESULT_TAG {
        return Err(Error::InvalidEncoding);
    }
    let result = params
        .decode(counted, &counts)
        .map_err(|_| Error::InvalidResult)?;
    if has_blanks != result.blanks.is_some() || blanks != result.blanks.unwrap_or(0) {
        return Err(Error::InvalidResult);
    }
    if result_bytes(&result) != bytes {
        return Err(Error::InvalidEncoding);
    }
    Ok(result)
}

fn result_bytes(result: &SingleChoiceResult) -> Vec<u8> {
    (
        RESULT_TAG,
        result.counts.as_slice(),
        result.blanks.is_some(),
        result.blanks.unwrap_or(0),
    )
        .abi_encode_params()
}

fn committed(bytes: Vec<u8>) -> (Bytes, B256) {
    let hash = keccak256(&bytes);
    (bytes.into(), hash)
}

fn check_commitment(bytes: &[u8], reference: &BlobRef, limit: usize) -> Result<(), Error> {
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    if !reference.matches(bytes) {
        return Err(Error::CommitmentMismatch);
    }
    Ok(())
}

/// A named field of Linux /proc/cpuinfo for tally diagnostics [BT-17].
#[cfg(feature = "server")]
pub fn cpu_field<'a>(info: &'a str, field: &'a str) -> impl Iterator<Item = &'a str> {
    info.lines().filter_map(move |line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == field).then(|| value.trim())
    })
}

/// Whether every CPU matches the listed x86-64-v2-AES Linux profile [BT-17].
#[cfg(feature = "server")]
pub fn listed_cpu(info: &str) -> bool {
    if !cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        return false;
    }
    let required = [
        "pni", "ssse3", "sse4_1", "sse4_2", "popcnt", "cx16", "lahf_lm", "aes",
    ];
    let mut cpus = cpu_field(info, "flags").peekable();
    cpus.peek().is_some()
        && cpus.all(|flags| {
            required
                .iter()
                .all(|feature| flags.split_whitespace().any(|flag| flag == *feature))
                && !flags
                    .split_whitespace()
                    .any(|flag| flag.starts_with("avx") || matches!(flag, "fma" | "fma4"))
        })
}
