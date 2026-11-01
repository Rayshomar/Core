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
//! - Each duration must **exceed** the target's lower bound: [`NO_CHAIN_LOWER_BOUND_SECS`] for
//!   `none`. `evm` has no bound until #52, which refuses it until then.
//!
//! Not called by the handlers yet: #140 wires it.

use alloy_primitives::Address;

use super::Config;

/// Whether the `insecure-dev` key backend is built (the `insecure-dev` feature, which #39 wires to
/// the backend); only then is *q* = 1 accepted ([TD-02]).
pub const INSECURE_DEV: bool = cfg!(feature = "insecure-dev");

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

/// Every [`Violation`] of `config` under `ctx`, in field order; `Ok` if there is none.
pub fn check(config: &Config, ctx: &GuardContext) -> Result<(), Vec<Violation>> {
    let _ = (config, ctx);
    todo!("pending #36: the guards (#140)")
}
