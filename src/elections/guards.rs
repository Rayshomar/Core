//! The security guards on an election's configuration: *t* ([SM-01]), *q* ([TD-02], [SM-19]),
//! the verifier set ([TD-03], [SM-16]) and the five durations (the validation side of [SM-38],
//! BA-16 point 2). The conformance tests are `tests/election_guards_conformance.rs`.
//!
//! **Proposed** (until `src/Design.md` §4 states them):
//! - [`check`] runs on every create and on every edit, over the merged configuration, and the
//!   request is a 422 `validation_failed` that lists each [`Violation`] by field name; no value is
//!   echoed. An edit refused this way leaves the stored row unchanged.
//! - The operator address is that of Core-API's operator key (`OPERATOR_KEY_REF`). Without an
//!   operator key, `POST /v1/elections` and `PATCH /v1/elections/{election_id}` are a 503, since
//!   [TD-03] cannot be checked.
//! - *q* = 1 is accepted only when the `insecure-dev` key backend is built ([`INSECURE_DEV`],
//!   ADR-0066); the handlers pass it as [`GuardContext::allow_single_attestation`].
//! - The verifier set holds at most [`MAX_VERIFIERS`] entries; [`Config::resolve`] refuses a longer
//!   one before it reads any entry.
//! - Each duration must **exceed** the target's lower bound: [`NO_CHAIN_LOWER_BOUND_SECS`] for
//!   `none`. `evm` has no bound until #52, which refuses it until then.
//!
//! [`create`](super::create) and [`edit`](super::edit) call [`enforce`] after the format checks
//! and the staging refusals, which keep `evm` out, so only `none`'s bound applies for now.

use std::collections::HashSet;

use alloy_primitives::Address;

use super::{Config, Problems};
use crate::error::ApiError;

/// Whether the `insecure-dev` key backend is built (the `insecure-dev` feature, which #39 wires to
/// the backend); only then is *q* = 1 accepted ([TD-02]).
pub const INSECURE_DEV: bool = cfg!(feature = "insecure-dev");

/// **Proposed:** the most entries `verifier_set` may hold ([TD-03]). It bounds the work of a request
/// and the verifier list that DKG round 0 (BA-21) and the BBSC receive.
pub const MAX_VERIFIERS: usize = 64;

/// **Proposed:** the lower bound of every duration of a no-chain (`none`) election, in seconds: a
/// development forced-inclusion bound of 5 s plus a margin of 5 s. Each duration must exceed it.
pub const NO_CHAIN_LOWER_BOUND_SECS: u32 = 10;

/// What [`check`] compares the configuration with.
#[derive(Clone, Debug)]
pub struct GuardContext {
    /// Core-API's operator address, which never is a verifier ([TD-03], [SM-16]).
    pub operator: Address,
    /// Whether *q* = 1 is accepted: [`INSECURE_DEV`] in the handlers ([TD-02], [SM-19]).
    pub allow_single_attestation: bool,
    /// The target's lower bound of every duration, in seconds ([SM-38]).
    pub lower_bound_secs: u32,
}

/// One rule the configuration breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// `threshold`: *t* < 2 ([SM-01]).
    Threshold,
    /// `attestations_required`: *q* < 2, or *q* = 1 without
    /// [`GuardContext::allow_single_attestation`] ([TD-02], [SM-19]).
    AttestationsRequired,
    /// `verifier_set`: fewer than *q* distinct, non-zero addresses (**Proposed**), so *q*
    /// attestations could never be reached.
    TooFewVerifiers,
    /// `verifier_set[i]`: the same address as an earlier entry (**Proposed**).
    DuplicateVerifier(usize),
    /// `verifier_set[i]`: the zero address (**Proposed**).
    ZeroVerifier(usize),
    /// `verifier_set[i]`: Core-API's operator address, in any letter case ([TD-03], [SM-16]).
    OperatorIsVerifier(usize),
    /// A duration (`dkg_round_secs`, `verification_window_secs`, `attestation_window_secs`,
    /// `decryption_window_secs` or `result_window_secs`, the field name) that does not exceed
    /// [`GuardContext::lower_bound_secs`] ([SM-38]).
    Duration(&'static str),
}

impl Violation {
    /// The field the 422 names, and why; never a value of the request.
    fn describe(&self, ctx: &GuardContext) -> (String, String) {
        let (field, why): (String, &str) = match self {
            Self::Threshold => ("threshold".into(), "must be at least 2"),
            Self::AttestationsRequired => (
                "attestations_required".into(),
                if INSECURE_DEV {
                    "must be at least 1"
                } else {
                    "must be at least 2 (1 only with the insecure-dev backend)"
                },
            ),
            Self::TooFewVerifiers => (
                "verifier_set".into(),
                "must hold at least attestations_required distinct, non-zero addresses",
            ),
            Self::DuplicateVerifier(i) => {
                (format!("verifier_set[{i}]"), "repeats an earlier address")
            }
            Self::ZeroVerifier(i) => (format!("verifier_set[{i}]"), "is the zero address"),
            Self::OperatorIsVerifier(i) => (
                format!("verifier_set[{i}]"),
                "is Core-API's operator address, which never is a verifier",
            ),
            Self::Duration(field) => {
                let why = format!("must exceed {} seconds", ctx.lower_bound_secs);
                return ((*field).into(), why);
            }
        };
        (field, why.into())
    }
}

/// Every [`Violation`] of `config` under `ctx`, in field order; `Ok` if there is none.
///
/// Addresses are compared as bytes, so the letter case of an entry never matters. An entry that
/// is not an address is left to the format check of [`Config::resolve`] and counts for nothing.
pub fn check(config: &Config, ctx: &GuardContext) -> Result<(), Vec<Violation>> {
    let mut out = Vec::new();
    if config.threshold < 2 {
        out.push(Violation::Threshold);
    }
    let q = config.attestations_required;
    if q < 1 || (q == 1 && !ctx.allow_single_attestation) {
        out.push(Violation::AttestationsRequired);
    }

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for (i, s) in config.verifier_set.iter().enumerate() {
        let Ok(a) = s.parse::<Address>() else {
            continue;
        };
        if a.is_zero() {
            entries.push(Violation::ZeroVerifier(i));
        } else if !seen.insert(a) {
            entries.push(Violation::DuplicateVerifier(i));
        } else if a == ctx.operator {
            entries.push(Violation::OperatorIsVerifier(i));
        }
    }
    if (seen.len() as i64) < i64::from(q) {
        out.push(Violation::TooFewVerifiers);
    }
    out.extend(entries);

    for (field, secs) in [
        ("dkg_round_secs", config.dkg_round_secs),
        ("verification_window_secs", config.verification_window_secs),
        ("attestation_window_secs", config.attestation_window_secs),
        ("decryption_window_secs", config.decryption_window_secs),
        ("result_window_secs", config.result_window_secs),
    ] {
        if i64::from(secs) <= i64::from(ctx.lower_bound_secs) {
            out.push(Violation::Duration(field));
        }
    }
    if out.is_empty() { Ok(()) } else { Err(out) }
}

/// [`check`] as the handlers need it: the 422 `validation_failed` that lists every violation by
/// field name.
pub fn enforce(config: &Config, ctx: &GuardContext) -> Result<(), ApiError> {
    let mut p = Problems::default();
    for v in check(config, ctx).err().unwrap_or_default() {
        let (field, why) = v.describe(ctx);
        p.add(field, why);
    }
    p.finish()
}
