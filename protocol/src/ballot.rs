//! The ballot-type framework (`docs/protocols/ballot-types.md` §1): the registry of types by `id`,
//! the parameter bytes and `params_hash` ([BT-14]), the tally width ([BT-10], [BT-11]) and the
//! canonical tally `tally/v1` ([BT-06], [BT-15], ADR-0071).
//!
//! Features: the plaintext side (parameters, `encode`, `validate`, `value_max`, the shape, the
//! tally width and `decode`) is in the default `client` feature and builds for wasm32. `server`
//! adds `Valid`, sanitization, widening and [`tally`], which run homomorphically and are native
//! only.

use std::fmt;

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

pub mod single_choice;
#[cfg(feature = "server")]
pub mod tally;

pub use single_choice::SingleChoice;

/// Errors of the ballot types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A ballot type `id` this build does not support.
    UnknownType,
    /// Parameters outside the type's rules, or parameter bytes that are not the canonical
    /// `abi.encode(id, params)` of valid parameters ([BT-14]).
    InvalidParams,
    /// Choices that `validate` refuses ([BT-04]).
    InvalidChoices,
    /// `N · weight_max · value_max` needs more than 64 bits, the widest tally type ([BT-10]).
    TallyWidth,
    /// A plaintext tally of the wrong length, or with more votes than counted ballots.
    InvalidTally,
    /// An error of the TFHE layer, e.g. a ballot the canonical computation cannot read.
    Fhe(crate::fhe::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownType => f.write_str("unknown ballot type"),
            Self::InvalidParams => f.write_str("invalid ballot parameters"),
            Self::InvalidChoices => f.write_str("invalid choices"),
            Self::TallyWidth => f.write_str("tally needs more than 64 bits"),
            Self::InvalidTally => f.write_str("invalid plaintext tally"),
            Self::Fhe(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

/// `weighting` of ballot types §1.3; its code is the order of the table there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weighting {
    /// One person, one vote: code `0`.
    None,
    /// The ballot counts *w* times: code `1`.
    Scale,
    /// The voter distributes up to *w* points: code `2`.
    Budget,
}

/// The parameters of an election's ballot type, one variant per type of the registry (ballot
/// types §2). Holds only valid parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Params {
    /// `single_choice/v1`.
    SingleChoice(SingleChoice),
}

impl Params {
    /// The ballot type `id`, e.g. `single_choice/v1`.
    pub fn id(&self) -> &'static str {
        todo!("#116")
    }

    /// Reads parameter bytes: the type is looked up by the `id` they start with
    /// ([`Error::UnknownType`] for an `id` not in the registry), and the bytes must be exactly
    /// the canonical `abi.encode(id, params)` of valid parameters ([`Error::InvalidParams`])
    /// ([BT-14]).
    pub fn from_param_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let _ = bytes;
        todo!("#116")
    }

    /// The parameter bytes `abi.encode(id, params)` ([BT-14]).
    pub fn param_bytes(&self) -> Vec<u8> {
        todo!("#116")
    }

    /// `params_hash = keccak256(param_bytes)` ([BT-14]).
    pub fn params_hash(&self) -> B256 {
        todo!("#116")
    }
}

/// The minimum tally width *W* (ballot types §1.2, [BT-10], [BT-11]): the smallest width of an
/// `FheUint` entry ([`EntryKind::Uint`](crate::fhe::EntryKind::Uint): 2–16 bits in steps of 2,
/// then 24–64 bits in steps of 8) with `W ≥ ⌈log₂(n · weight_max · value_max + 1)⌉`, where `n`
/// is the number of voter leaves. [`Error::TallyWidth`] when the product overflows `u64` or so
/// needs more than 64 bits.
pub fn min_tally_width(n: u64, weight_max: u64, value_max: u64) -> Result<u16, Error> {
    let _ = (n, weight_max, value_max);
    todo!("#116")
}
