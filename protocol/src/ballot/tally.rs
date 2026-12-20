//! Sanitization, widening and the canonical tally `tally/v1` (`docs/protocols/ballot-types.md`
//! §1.2 and §1.5, BA-04, ADR-0071; [BT-06], [BT-15]). Feature `server`.
//!
//! **Conditions of `tally/v1`** (ADR-0071 points 2–5), which every build with this module meets:
//! - TFHE-rs pinned exactly (`=1.8.1`) with classic PBS parameters, and
//!   `set_deterministic_pbs_execution(true)` on the server key [`tally_v1`] uses;
//! - the FFT plan pinned to Dif4: the feature `server` enables
//!   `tfhe/experimental-force_fft_algo_dif4`;
//! - scalar kernels: pulp's run-time SIMD detection is patched out (`vendor/README.md`). A build
//!   without the patch (e.g. `protocol` outside this workspace, without its `[patch.crates-io]`)
//!   on an AVX2 CPU would compute other bytes, so [`tally_v1`] refuses to run when pulp detects
//!   AVX2 on x86-64 ([`Error::NonCanonicalBuild`]);
//! - every TFHE-rs operation in a one-thread rayon pool, so `add_parallelized` always propagates
//!   carries sequentially. Ballots, entries and the nodes of one tree level run in parallel on
//!   the caller's pool, each in its own one-thread pool; results are collected in order and no
//!   rayon reduction runs over ciphertexts.
//!
//! The reference digests of `test-vectors/tally-v1.json` check these conditions on each listed
//! platform (ADR-0071 point 9, CI job `tally-platform`).

use alloy_primitives::B256;
use rayon::prelude::*;
use tfhe::integer::RadixCiphertext;
use tfhe::prelude::*;
use tfhe::{FheBool, FheUint, FheUintId, ServerKey, Tag};

use super::{Error, Params, min_tally_width};
use crate::fhe::{ElectionContext, ElectionKeys, expand_ballot};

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

/// An `FheUint<Id>` without its `Id`, so it can cross threads: a generic `Id` is not `Send`.
type Raw = (RadixCiphertext, Tag);

fn raw<Id: FheUintId>(x: FheUint<Id>) -> Raw {
    let (ct, _, tag, _) = x.into_raw_parts();
    (ct, tag)
}

/// The `FheUint<Id>` of `raw`; casts and additions leave the re-randomization metadata default.
fn fhe<Id: FheUintId>((ct, tag): Raw) -> FheUint<Id> {
    FheUint::from_raw_parts(ct, Id::default(), tag, Default::default())
}

/// The stages of one ballot, `widened` at the tally type.
struct BallotStages {
    expanded: Vec<FheBool>,
    valid: FheBool,
    sanitized: Vec<FheBool>,
    widened: Vec<Raw>,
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
///
/// The sequence, per ballot (each in its own one-thread pool, with `keys.evk` switched to
/// deterministic PBS):
/// 1. read, proof verification and expansion with the casting key, the code of
///    [`verify_ballot`](crate::fhe::verify_ballot) ([BT-09]); the ballots were verified before
///    they were counted, so a ballot that fails here is an error, not a zero;
/// 2. `Valid` of the type, e.g. [`SingleChoice::valid`](super::SingleChoice::valid);
/// 3. [`sanitize`], then [`widen`] to `FheUint<Id>`.
///
/// Then, per entry: the widened entries of the ballots in counted-list order are the leaves of a
/// balanced binary tree; each level adds positions (0, 1), (2, 3), … with `add_parallelized`
/// (the high-level `+`), and an odd last element moves up unchanged, until one ciphertext
/// remains (ADR-0071 point 8).
///
/// Errors: [`Error::InvalidParams`] when `ctx` records another ballot type or `params_hash`;
/// [`Error::TallyWidth`] when `Id` is not `ctx.tally_width` bits wide or cannot hold the count of
/// `ballots`; [`Error::NoBallots`] for an empty list; [`Error::NonCanonicalBuild`] on x86-64 when
/// pulp detects AVX2, i.e. the build lacks the pulp patch; [`Error::Fhe`] when `keys.evk` has no
/// casting key or a ballot does not read, verify or expand.
pub fn tally_v1<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &ElectionKeys<'_>,
) -> Result<Vec<FheUint<Id>>, Error> {
    let key = deterministic_key::<Id>(ctx, params, ballots.len(), keys)?;
    let widened = ballots
        .par_iter()
        .map(|b| ballot_stages::<Id>(ctx, params, b, keys, &key).map(|s| s.widened))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sum::<Id>(&key, widened).into_iter().map(fhe).collect())
}

/// [`tally_v1`] with every intermediate stage, for the reference digests (ADR-0071 point 9).
pub fn tally_v1_stages<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &ElectionKeys<'_>,
) -> Result<TallyStages<Id>, Error> {
    let key = deterministic_key::<Id>(ctx, params, ballots.len(), keys)?;
    let stages = ballots
        .par_iter()
        .map(|b| ballot_stages::<Id>(ctx, params, b, keys, &key))
        .collect::<Result<Vec<_>, _>>()?;
    let tally = sum::<Id>(&key, stages.iter().map(|s| s.widened.clone()).collect());
    let mut all = TallyStages {
        expanded: Vec::new(),
        valid: Vec::new(),
        sanitized: Vec::new(),
        widened: Vec::new(),
        tally: tally.into_iter().map(fhe).collect(),
    };
    for s in stages {
        all.expanded.push(s.expanded);
        all.valid.push(s.valid);
        all.sanitized.push(s.sanitized);
        all.widened.push(s.widened.into_iter().map(fhe).collect());
    }
    Ok(all)
}

/// Checks the inputs of [`tally_v1`] and returns `keys.evk` with deterministic PBS execution
/// (ADR-0071 point 2).
fn deterministic_key<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    counted: usize,
    keys: &ElectionKeys<'_>,
) -> Result<ServerKey, Error> {
    if counted == 0 {
        return Err(Error::NoBallots);
    }
    // The patched pulp never detects a SIMD level; an unpatched one does on an AVX2 CPU.
    #[cfg(target_arch = "x86_64")]
    if pulp::x86::V3::try_new().is_some() {
        return Err(Error::NonCanonicalBuild);
    }
    if ctx.ballot_type != params.id() || ctx.params_hash != params.params_hash() {
        return Err(Error::InvalidParams);
    }
    let Params::SingleChoice(p) = params;
    // No overflow (S7): W holds the count of every counted ballot at its largest value.
    let needed = min_tally_width(counted as u64, 1, p.value_max())?;
    let width = FheUint::<Id>::num_bits();
    if width != usize::from(ctx.tally_width) || width < usize::from(needed) {
        return Err(Error::TallyWidth);
    }
    if !keys.evk.has_cpk_key_switching_key_material() {
        return Err(Error::Fhe(crate::fhe::Error::NoCastingKey));
    }
    let (mut isk, ksk, comp, decomp, ns, nsc, rr, oprf, tk, tag) =
        keys.evk.clone().into_raw_parts();
    isk.set_deterministic_pbs_execution(true);
    Ok(ServerKey::from_raw_parts(
        isk, ksk, comp, decomp, ns, nsc, rr, oprf, tk, tag,
    ))
}

/// Runs `f` in a new one-thread rayon pool with `key` as its server key (ADR-0071 point 5).
fn one_thread<R: Send>(key: &ServerKey, f: impl FnOnce() -> R + Send) -> R {
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("one-thread rayon pool")
        .install(|| tfhe::with_server_key_as_context(key.clone(), f))
}

/// One safely serialized, width-specific zero under the approved EvK [TD-16].
pub(crate) fn zero_entry<Id: FheUintId>(key: &ServerKey) -> Result<Vec<u8>, Error>
where
    FheUint<Id>: crate::fhe::TfheObject,
{
    one_thread(key, || {
        let zero = FheUint::<Id>::try_encrypt_trivial(0u8)
            .map_err(|_| Error::Fhe(crate::fhe::Error::NotConformant))?;
        crate::fhe::safe_serialize(&zero).map_err(Error::Fhe)
    })
}

/// Steps 1–3 of [`tally_v1`] for one ballot, in one one-thread pool.
fn ballot_stages<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballot: &CountedBallot<'_>,
    keys: &ElectionKeys<'_>,
    key: &ServerKey,
) -> Result<BallotStages, Error> {
    let Params::SingleChoice(p) = params;
    let shape = p.shape();
    let keys = ElectionKeys { evk: key, ..*keys };
    one_thread(key, || {
        let list = expand_ballot(ctx, ballot.leaf, ballot.ct, &shape, &keys).map_err(Error::Fhe)?;
        let expanded = (0..shape.0.len())
            .map(|j| match list.get::<FheBool>(j) {
                Ok(Some(m)) => Ok(m),
                _ => Err(Error::Fhe(crate::fhe::Error::NotConformant)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let valid = p.valid(ballot.weight, &expanded);
        let sanitized = sanitize(&valid, &expanded);
        let widened = widen::<Id>(&sanitized).into_iter().map(raw).collect();
        Ok(BallotStages {
            expanded,
            valid,
            sanitized,
            widened,
        })
    })
}

/// The sum of ADR-0071 point 8 for every entry: `widened[i][j]` is entry `j` of ballot `i`, at
/// least one ballot. Each addition runs in its own one-thread pool.
fn sum<Id: FheUintId>(key: &ServerKey, widened: Vec<Vec<Raw>>) -> Vec<Raw> {
    let entries = widened[0].len();
    let mut columns: Vec<Vec<Raw>> = (0..entries)
        .map(|_| Vec::with_capacity(widened.len()))
        .collect();
    for ballot in widened {
        for (j, m) in ballot.into_iter().enumerate() {
            columns[j].push(m);
        }
    }
    columns
        .into_par_iter()
        .map(|mut level| {
            while level.len() > 1 {
                let mut pairs = Vec::with_capacity(level.len().div_ceil(2));
                let mut it = level.into_iter();
                while let Some(a) = it.next() {
                    pairs.push((a, it.next()));
                }
                level = pairs
                    .into_par_iter()
                    .map(|(a, b)| match b {
                        Some(b) => one_thread(key, || raw(fhe::<Id>(a) + fhe::<Id>(b))),
                        None => a,
                    })
                    .collect();
            }
            level.pop().expect("at least one ballot")
        })
        .collect()
}
