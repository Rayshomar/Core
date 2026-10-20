//! Shared types, ballot types, Merkle trees, hashing and data formats. Design: `wasm/Design.md` §8, BA-25.
//!
//! Implemented: the domain-tagged hashes, `ElectionConfig` and `config_hash`, `BlobRef` and the
//! board entry kinds ([`encoding`], `docs/protocols/data-formats.md` §3–4 and §6, [DF-17], [DF-07],
//! [DF-05]), and the identifiers ([`ids`], data formats §5).

use std::fmt;

pub mod encoding;
pub mod ids;

/// Errors of this crate's parsing and validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An enum code (credential kind, board entry kind) that is not defined.
    UnknownCode(u8),
    /// Not a UUID, or a UUID of another version or variant than RFC 9562 version 7.
    NotUuidV7,
    /// An external ID longer than 128 characters.
    ExternalIdTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCode(c) => write!(f, "unknown code {c}"),
            Self::NotUuidV7 => f.write_str("not a UUID v7"),
            Self::ExternalIdTooLong => f.write_str("external ID longer than 128 characters"),
        }
    }
}

impl std::error::Error for Error {}
