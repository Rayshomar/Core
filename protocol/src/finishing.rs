//! Shared Finishing payload interfaces pending #42.

use alloy_primitives::{B256, Bytes};

use crate::ballot::SingleChoice;
use crate::ballot::single_choice::SingleChoiceResult;
use crate::encoding::BlobRef;
use crate::fhe::ElectionContext;

/// A Finishing payload could not be encoded or read.
#[derive(Debug)]
pub struct Error;

/// Recomputes the built-in reference vector and checks its digests ([BT-16]).
#[cfg(feature = "server")]
pub fn check_tally_reference() -> bool {
    todo!("pending #42")
}

/// Encodes ordered tally entries with their payload commitment ([DF-25]).
pub fn encode_tally(_entries: &[Bytes]) -> (Bytes, B256) {
    todo!("pending #42")
}

/// Reads tally entries checked against their reference and frozen context ([DF-25]).
pub fn decode_tally(
    _bytes: &[u8],
    _reference: &BlobRef,
    _context: &ElectionContext,
    _entries: usize,
) -> Result<Vec<Bytes>, Error> {
    todo!("pending #42")
}

/// Encodes a partial share and proof with their payload commitment ([DF-26]).
pub fn encode_partial(_share: &[u8], _proof: &[u8]) -> (Bytes, B256) {
    todo!("pending #42")
}

/// Reads a committed partial for the frozen backend ([DF-26]).
pub fn decode_partial(
    _bytes: &[u8],
    _reference: &BlobRef,
    _backend: &str,
) -> Result<(Bytes, Bytes), Error> {
    todo!("pending #42")
}

/// Encodes a single-choice result and its attestation commitment ([DF-27]).
pub fn encode_single_choice_result(
    _params: &SingleChoice,
    _counted: u64,
    _counts: &[u64],
) -> Result<(Bytes, B256), Error> {
    todo!("pending #42")
}

/// Reads a single-choice result against the frozen parameters and counted length ([DF-27]).
pub fn decode_single_choice_result(
    _bytes: &[u8],
    _params: &SingleChoice,
    _counted: u64,
) -> Result<SingleChoiceResult, Error> {
    todo!("pending #42")
}
