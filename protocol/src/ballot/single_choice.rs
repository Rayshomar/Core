//! `single_choice/v1` (`docs/protocols/ballot-types.md` §2.1): one choice among *J* candidates,
//! optionally blank, encoded one-hot as *J* `FheBool`s ([BT-03], [BT-07], [BT-08]).

use serde::{Deserialize, Serialize};

use super::{Error, Weighting};
use crate::fhe::BallotShape;

#[allow(missing_docs)] // the documentation is the NatSpec of the Solidity file
mod sol_types {
    alloy_sol_types::sol!(
        #[sol(all_derives)]
        "../contracts/src/interfaces/BallotTypes.sol"
    );
}
pub use sol_types::SingleChoiceParams;

/// The type `id`.
pub const ID: &str = "single_choice/v1";

/// Valid `single_choice/v1` parameters: `1 ≤ candidates ≤ MAX_BALLOT_BLOCKS` and, until #58,
/// `weighting = 0` (ballot types §2.1).
///
/// Its JSON form is the API's view of the struct ([BT-14]):
/// `{"candidates": 3, "allow_blank": true, "weighting": "none"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SingleChoiceJson", into = "SingleChoiceJson")]
pub struct SingleChoice(SingleChoiceParams);

/// The JSON view of [`SingleChoiceParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleChoiceJson {
    /// Number of candidates *J*.
    pub candidates: u16,
    /// Whether a blank ballot is valid.
    pub allow_blank: bool,
    /// Weighting (ballot types §1.3).
    pub weighting: Weighting,
}

impl TryFrom<SingleChoiceJson> for SingleChoice {
    type Error = Error;

    fn try_from(json: SingleChoiceJson) -> Result<Self, Error> {
        let _ = json;
        todo!("#116")
    }
}

impl From<SingleChoice> for SingleChoiceJson {
    fn from(params: SingleChoice) -> Self {
        let _ = params;
        todo!("#116")
    }
}

/// The plaintext result of a `single_choice/v1` tally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleChoiceResult {
    /// Votes per candidate, in candidate order.
    pub counts: Vec<u64>,
    /// Blank ballots, `counted − Σ counts`, when `allow_blank`; `None` otherwise.
    pub blanks: Option<u64>,
}

impl SingleChoice {
    /// Checks `params` against the rules of ballot types §2.1; [`Error::InvalidParams`] for
    /// `candidates` 0 or over [`MAX_BALLOT_BLOCKS`](crate::fhe::MAX_BALLOT_BLOCKS), or a
    /// `weighting` other than `0` ([BT-14]).
    pub fn new(params: SingleChoiceParams) -> Result<Self, Error> {
        let _ = params;
        todo!("#116")
    }

    /// The Solidity-ABI struct.
    pub fn params(&self) -> &SingleChoiceParams {
        &self.0
    }

    /// The entry shape: exactly `candidates` [`EntryKind::Bool`](crate::fhe::EntryKind::Bool)
    /// entries, so the proof alone bounds every entry and `Valid` checks only the sum ([BT-03],
    /// [BT-07], [BT-08]).
    pub fn shape(&self) -> BallotShape {
        todo!("#116")
    }

    /// Client-side validation ([BT-04]): `choices` are candidate indices; exactly one, or none
    /// when `allowBlank`. [`Error::InvalidChoices`] otherwise, and for an index out of range.
    pub fn validate(&self, choices: &[u16]) -> Result<(), Error> {
        let _ = choices;
        todo!("#116")
    }

    /// The plaintext entries `[m₀ … m_{J−1}]` of [`shape`](Self::shape): one-hot, `m_j = 1`
    /// for the chosen candidate ([BT-03]). Runs [`validate`](Self::validate) first and refuses
    /// what it refuses ([BT-04]).
    pub fn encode(&self, choices: &[u16]) -> Result<Vec<u64>, Error> {
        let _ = choices;
        todo!("#116")
    }

    /// The largest value an entry can take, `1` ([BT-13]).
    pub fn value_max(&self) -> u64 {
        todo!("#116")
    }

    /// Decodes the plaintext tally `v_tally` of `counted` ballots: votes per candidate and, when
    /// `allowBlank`, the blanks. [`Error::InvalidTally`] for a `v_tally` of other than
    /// `candidates` entries or with `Σ v_tally > counted`.
    pub fn decode(&self, counted: u64, v_tally: &[u64]) -> Result<SingleChoiceResult, Error> {
        let _ = (counted, v_tally);
        todo!("#116")
    }
}

#[cfg(feature = "server")]
impl SingleChoice {
    /// The validity predicate `Valid(params, weight, ct)` on the expanded entries of one ballot
    /// ([BT-06]): `Σ m_j = 1`, or `Σ m_j ≤ 1` when `allowBlank`. A fixed sequence of TFHE-rs
    /// operations, versioned with [`ID`] (ADR-0071 point 7). `weight` is unused with
    /// `weighting = none`. Runs with the calling thread's server key.
    pub fn valid(&self, weight: u64, entries: &[tfhe::FheBool]) -> tfhe::FheBool {
        let _ = (weight, entries);
        todo!("#116")
    }
}
