//! Identifiers of `docs/protocols/data-formats.md` §5 (ADR-0064, ADR-0069).
//!
//! Only parsing, validation and conversion: generating a UUID v7 needs a random source, which is
//! the caller's (Core-API), so this crate builds for wasm32 without `getrandom`. With serde, hashes,
//! addresses and byte strings ([`B256`], [`Address`], [`alloy_primitives::Bytes`]) are `0x`-prefixed
//! lowercase hex; addresses are also read in EIP-55 form.

use std::{fmt, str::FromStr};

use alloy_primitives::{Address, B256, FixedBytes};
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant};

use crate::{Error, encoding::board_id};

/// `core_instance_id`: `bytes32`, configured per Core deployment, so registration messages of
/// different deployments can't collide (data formats §5).
pub type CoreInstanceId = B256;

/// `election_id` (data formats §5).
pub type ElectionId = Uuid7;

/// `attempt_id` (data formats §5).
pub type AttemptId = Uuid7;

/// A Core-internal identifier: an RFC 9562 UUID of version 7, time-ordered (data formats §5,
/// ADR-0064). In JSON it is the hyphenated string; in hashes its 16 bytes, see [`Uuid7::bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "Uuid", try_from = "Uuid")]
pub struct Uuid7(Uuid);

impl Uuid7 {
    /// The UUID's 16 bytes in big-endian order: the `bytes16 election_id` of the tagged hashes
    /// (data formats §3).
    pub fn bytes(&self) -> FixedBytes<16> {
        FixedBytes(self.0.into_bytes())
    }

    /// The no-chain board ID of this attempt: `address(uint160(uint128(attempt_id)))`
    /// ([DF-17], data formats §5).
    pub fn board_id(&self) -> Address {
        board_id(self.bytes())
    }
}

impl TryFrom<Uuid> for Uuid7 {
    type Error = Error;

    fn try_from(uuid: Uuid) -> Result<Self, Error> {
        if uuid.get_version_num() == 7 && uuid.get_variant() == Variant::RFC4122 {
            Ok(Self(uuid))
        } else {
            Err(Error::NotUuidV7)
        }
    }
}

impl From<Uuid7> for Uuid {
    fn from(id: Uuid7) -> Uuid {
        id.0
    }
}

impl FromStr for Uuid7 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Uuid::parse_str(s).map_err(|_| Error::NotUuidV7)?.try_into()
    }
}

impl fmt::Display for Uuid7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

/// An opaque external ID from the Interface (election, voter, authority, organization): at most
/// [`ExternalId::MAX_CHARS`] characters, never PII (data formats §5, P1).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ExternalId(String);

impl ExternalId {
    /// Maximum length in Unicode characters.
    pub const MAX_CHARS: usize = 128;

    /// The ID as a string, the `string external_id` of `reg_msg` (data formats §3).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExternalId {
    type Error = Error;

    fn try_from(s: String) -> Result<Self, Error> {
        if s.chars().count() > Self::MAX_CHARS {
            return Err(Error::ExternalIdTooLong);
        }
        Ok(Self(s))
    }
}

impl From<ExternalId> for String {
    fn from(id: ExternalId) -> String {
        id.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Data formats §5: a UUID v7 parses and keeps its bytes; other versions are rejected.
    #[test]
    fn uuid7_accepts_only_version_7() {
        let id: Uuid7 = "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80".parse().unwrap();
        assert_eq!(id.to_string(), "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80");
        assert_eq!(id.bytes().to_string(), "0x0192f4a87b3c7d2e8f1a3b4c5d6e7f80");
        for bad in [
            "0192f4a8-7b3c-4d2e-8f1a-3b4c5d6e7f80", // version 4
            "0192f4a8-7b3c-7d2e-cf1a-3b4c5d6e7f80", // not the RFC variant
            "00000000-0000-0000-0000-000000000000",
            "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f8", // too short
            "not a uuid",
        ] {
            assert_eq!(bad.parse::<Uuid7>(), Err(Error::NotUuidV7), "{bad}");
            assert!(
                serde_json::from_value::<Uuid7>(bad.into()).is_err(),
                "{bad}"
            );
        }
        let json = serde_json::to_value(id).unwrap();
        assert_eq!(json, "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80");
        assert_eq!(serde_json::from_value::<Uuid7>(json).unwrap(), id);
    }

    /// [DF-17] The board ID of the attempt UUID of the Foundry vectors.
    #[test]
    fn board_id_from_uuid_matches_foundry_vector() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/encodings.json")).unwrap();
        let c = &all["board_id"][0];
        let id: AttemptId = c["uuid"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            id.board_id(),
            c["board_id"].as_str().unwrap().parse::<Address>().unwrap()
        );
    }

    /// Data formats §5: external IDs of up to 128 characters, counted as characters, not bytes.
    #[test]
    fn external_id_at_most_128_characters() {
        let ok = "ی".repeat(128); // 256 bytes
        assert_eq!(ExternalId::try_from(ok.clone()).unwrap().as_str(), ok);
        assert!(ExternalId::try_from(String::new()).is_ok());
        let long = "a".repeat(129);
        assert_eq!(
            ExternalId::try_from(long.clone()),
            Err(Error::ExternalIdTooLong)
        );
        assert!(serde_json::from_value::<ExternalId>(long.into()).is_err());
    }

    /// Data formats §5: hex values are written `0x`-prefixed lowercase; malformed hex is rejected.
    #[test]
    fn hex_is_0x_lowercase_and_malformed_hex_rejected() {
        let a: Address =
            serde_json::from_value("0x5FbDB2315678afecb367f032d93F642f64180aa3".into()).unwrap(); // EIP-55
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            "0x5fbdb2315678afecb367f032d93f642f64180aa3"
        );
        let h = CoreInstanceId::repeat_byte(0xab);
        assert_eq!(
            serde_json::to_value(h).unwrap(),
            format!("0x{}", "ab".repeat(32))
        );
        for bad in [
            format!("0x{}", "ab".repeat(31)),     // 31 bytes
            format!("0x{}a", "ab".repeat(31)),    // odd length
            format!("0x{}zz", "ab".repeat(31)),   // not hex
            format!("0x{}abab", "ab".repeat(31)), // 33 bytes
        ] {
            assert!(
                serde_json::from_value::<CoreInstanceId>(bad.clone().into()).is_err(),
                "{bad}"
            );
        }
        assert!(
            serde_json::from_value::<Address>("0x5fbdb2315678afecb367f032d93f642f64180a".into())
                .is_err()
        );
        assert!(serde_json::from_value::<alloy_primitives::Bytes>("0x0g".into()).is_err());
    }
}
