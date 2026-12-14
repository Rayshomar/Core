//! Shared types, ballot types, Merkle trees, hashing and data formats. Design: `wasm/Design.md` §8, BA-25.
//!
//! Implemented: the domain-tagged hashes, `ElectionConfig` and `config_hash`, `BlobRef` and the
//! board entry kinds ([`encoding`], `docs/protocols/data-formats.md` §3–4 and §6, [DF-17], [DF-07],
//! [DF-05]), the no-chain ballot signature hash ([DF-20]), and the identifiers and their strict text
//! forms ([`ids`], data formats §5, [DF-18], [DF-19]), credentials and the SPK fingerprint
//! ([`credential`], eligibility §1, [KG-07]), the eligibility leaf, the Merkle tree and eligibility
//! proofs ([`merkle`], eligibility §3, [DF-17], [EL-10]), and signature and PoP verification
//! ([`signature`], data formats §3.1, eligibility §1–2, [DF-21], [EL-04], [EL-05], [EL-15]), and
//! the TFHE parameters, ballot shapes and safe (de)serialization of TFHE objects with measured
//! size limits, hash checks before parsing and conformance (`fhe`, feature `client`, data
//! formats §2, [DF-01]–[DF-04], [DF-23], [DF-24], [SM-04]), with local test keys under the
//! feature `test-keys`, and the election context and ballot verification with metadata binding,
//! the pinned proof setting and casting-key expansion (`fhe::ElectionContext`,
//! `fhe::verify_ballot`, feature `server`, ballot submission §1 and §5, [SM-03], [BS-25],
//! [BT-09]), and the ballot-type framework with `single_choice/v1` (`ballot`, ballot types §1,
//! §1.2 and §2.1): parameter bytes and `params_hash` ([BT-14]), shape, `encode`, `validate`,
//! `value_max` and `decode` ([BT-03], [BT-04], [BT-07], [BT-08], [BT-13]) and the minimum tally
//! width ([BT-10], [BT-11]) and the reader of cipher tally entries (`fhe::read_tally_entry`,
//! [DF-01], [DF-02]) under `client`, and `Valid`, sanitization, widening and the canonical tally
//! `tally/v1` (`ballot::tally::tally_v1`, ADR-0071, [BT-06], [BT-15]) under `server`, which also
//! pins the FFT plan; seeded keys and ballots for its reference digests under `test-keys`.
//!
//! **Proposed** (until data formats §6 fixes them): the board entry payloads and `verify_log`
//! ([`board`], data formats §6, [DF-13], [DF-14], [DF-15]).

use std::fmt;

#[cfg(feature = "client")]
pub mod ballot;
pub mod board;
pub mod credential;
pub mod encoding;
#[cfg(feature = "client")]
pub mod fhe;
#[cfg(feature = "client")]
pub mod finishing;
pub mod ids;
pub mod merkle;
pub mod sealed_secret;
pub mod signature;

/// Errors of this crate's parsing and validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An enum code (credential kind, board entry kind) that is not defined.
    UnknownCode(u8),
    /// Not a UUID, or a UUID of another version or variant than RFC 9562 version 7.
    NotUuidV7,
    /// An external ID that is empty, longer than 128 bytes, or not printable ASCII ([DF-18]).
    InvalidExternalId,
    /// Hex or UUID text in another form than the one accepted ([DF-19]).
    NonCanonicalText,
    /// A Merkle tree without leaves ([EL-10]).
    EmptyTree,
    /// A credential value of the wrong length for its kind, a P-256 key not on the curve, or the
    /// zero address (eligibility §1).
    InvalidCredential,
    /// Leaf-list bytes that are not a canonical, sorted `abi.encode(LeafEntry[])` (eligibility §3).
    InvalidLeafList,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCode(c) => write!(f, "unknown code {c}"),
            Self::NotUuidV7 => f.write_str("not a UUID v7"),
            Self::InvalidExternalId => {
                f.write_str("external ID not 1-128 printable ASCII characters")
            }
            Self::NonCanonicalText => f.write_str("not the canonical text form"),
            Self::EmptyTree => f.write_str("Merkle tree without leaves"),
            Self::InvalidCredential => f.write_str("invalid credential for its kind"),
            Self::InvalidLeafList => f.write_str("invalid leaf list"),
        }
    }
}

impl std::error::Error for Error {}
