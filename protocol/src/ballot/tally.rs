//! Sanitization, widening and the canonical tally `tally/v1` (`docs/protocols/ballot-types.md`
//! §1.2 and §1.5, BA-04, ADR-0071; [BT-06], [BT-15]). Feature `server`.

use alloy_primitives::B256;
use tfhe::prelude::*;
use tfhe::{FheBool, FheUint, FheUintId};

use super::{Error, Params};
use crate::fhe::{ElectionContext, ElectionKeys};

/// One ballot of the counted list.
#[derive(Clone, Copy, Debug)]
pub struct CountedBallot<'a> {
    /// The eligibility leaf the ballot was submitted under, which its proof's metadata binds.
    pub leaf: B256,
    /// The voter's weight from the leaf; `1` when unweighted.
    pub weight: u64,
    /// The ballot bytes, a proven list.
    pub ct: &'a [u8],
}

/// Every stage of [`tally_v1`], per ballot in counted-list order and per entry; ADR-0071 point 9
/// hashes each of them.
pub struct TallyStages<Id: FheUintId> {
    /// The entries expanded in the sanitizing mode ([BT-09]).
    pub expanded: Vec<Vec<FheBool>>,
    /// `Valid` per ballot.
    pub valid: Vec<FheBool>,
    /// The sanitized entries.
    pub sanitized: Vec<Vec<FheBool>>,
    /// The sanitized entries widened to the tally type.
    pub widened: Vec<Vec<FheUint<Id>>>,
    /// The cipher tally, one per tally entry.
    pub tally: Vec<FheUint<Id>>,
}

/// Sanitization ([BT-06], BA-04): `select(valid, m, 0)` for every entry, so an invalid ballot
/// becomes all zeros and a valid one is unchanged. Runs with the calling thread's server key.
pub fn sanitize(valid: &FheBool, entries: &[FheBool]) -> Vec<FheBool> {
    let zero = FheBool::encrypt_trivial(false);
    entries.iter().map(|m| valid.select(m, &zero)).collect()
}

/// Widening to the tally type `FheUint<W>` (ballot types §1.2), value unchanged. Runs with the
/// calling thread's server key.
pub fn widen<Id: FheUintId>(entries: &[FheBool]) -> Vec<FheUint<Id>> {
    entries
        .iter()
        .map(|m| FheUint::<Id>::cast_from(m.clone()))
        .collect()
}

/// The cipher tally `c_tally` in the canonical computation `tally/v1` ([BT-06], [BT-15],
/// ADR-0071 points 1–8): every ballot of `ballots`, in counted-list order, expanded in the
/// sanitizing mode with `keys`, `Valid`, sanitized, widened to `FheUint<Id>` and summed per entry
/// in the fixed balanced tree, each TFHE-rs operation in a one-thread rayon pool. Returns one
/// ciphertext per tally entry. Its bytes do not depend on the caller's thread pool.
pub fn tally_v1<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &ElectionKeys<'_>,
) -> Result<Vec<FheUint<Id>>, Error> {
    let _ = (ctx, params, ballots, keys);
    todo!("#117")
}

/// [`tally_v1`] with every intermediate stage, for the reference digests (ADR-0071 point 9).
pub fn tally_v1_stages<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &ElectionKeys<'_>,
) -> Result<TallyStages<Id>, Error> {
    let _ = (ctx, params, ballots, keys);
    todo!("#117")
}
