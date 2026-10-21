//! Identifiers of `docs/protocols/data-formats.md` §5 (ADR-0064, ADR-0069, ADR-0070).
//!
//! Only parsing, validation and conversion: generating a UUID v7 needs a random source, which is
//! the caller's (Core-API), so this crate builds for wasm32 without `getrandom`. Every value has one
//! accepted text form ([DF-19]): hashes, addresses and byte strings ([`B256`], [`Address`],
//! [`alloy_primitives::Bytes`]) are `0x`-prefixed lowercase hex, and an address may also be in
//! EIP-55 form with a valid checksum; a [`Uuid7`] is hyphenated lowercase. alloy's own serde writes
//! these forms but reads others too, so JSON fields of the alloy types are read with [`strict_hex`].

use std::{fmt, str::FromStr};

use alloy_primitives::{Address, B256, Bytes, FixedBytes};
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
/// ADR-0064). In text and JSON it is the hyphenated lowercase string, the only form accepted
/// ([DF-19]); in hashes its 16 bytes, see [`Uuid7::bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "Uuid", try_from = "String")]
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

    /// Accepts only the hyphenated lowercase form ([DF-19]): not uppercase, simple, `urn:uuid:` or
    /// braced.
    fn from_str(s: &str) -> Result<Self, Error> {
        let id: Self = Uuid::try_parse(s)
            .map_err(|_| Error::NotUuidV7)?
            .try_into()?;
        if id.to_string() != s {
            return Err(Error::NonCanonicalText);
        }
        Ok(id)
    }
}

impl TryFrom<String> for Uuid7 {
    type Error = Error;

    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}

impl fmt::Display for Uuid7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

/// An opaque external ID from the Interface (election, voter, authority, organization): 1 to
/// [`ExternalId::MAX_LEN`] printable ASCII characters (0x21–0x7E), so characters, bytes and UTF-16
/// units count the same; never PII ([DF-18], data formats §5, ADR-0070, P1).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ExternalId(String);

impl ExternalId {
    /// Maximum length in bytes, which equals characters.
    pub const MAX_LEN: usize = 128;

    /// The ID as a string, the `string external_id` of `reg_msg` (data formats §3).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExternalId {
    type Error = Error;

    /// Rejects an empty ID, more than [`ExternalId::MAX_LEN`] bytes, and any byte outside
    /// 0x21–0x7E: space, control characters and non-ASCII ([DF-18]).
    fn try_from(s: String) -> Result<Self, Error> {
        if s.is_empty() || s.len() > Self::MAX_LEN || !s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(Error::InvalidExternalId);
        }
        Ok(Self(s))
    }
}

impl From<ExternalId> for String {
    fn from(id: ExternalId) -> String {
        id.0
    }
}

/// A hex value with one accepted text form ([DF-19], data formats §5): `0x` and lowercase hex; an
/// [`Address`] may instead carry a valid EIP-55 checksum. Uppercase hex, hex without `0x` and a
/// mixed-case address with a wrong checksum are rejected, so stored or compared strings are canonical.
pub trait StrictHex: Sized {
    /// Parses `s`, rejecting every other form with [`Error::NonCanonicalText`].
    fn from_strict_hex(s: &str) -> Result<Self, Error>;
}

/// Checks the `0x` prefix and lowercase hex digits; the length is the type's parser's.
fn lower_hex(s: &str) -> Result<(), Error> {
    match s.strip_prefix("0x") {
        Some(hex) if hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => Ok(()),
        _ => Err(Error::NonCanonicalText),
    }
}

impl<const N: usize> StrictHex for FixedBytes<N> {
    fn from_strict_hex(s: &str) -> Result<Self, Error> {
        lower_hex(s)?;
        s.parse().map_err(|_| Error::NonCanonicalText)
    }
}

impl StrictHex for Bytes {
    fn from_strict_hex(s: &str) -> Result<Self, Error> {
        lower_hex(s)?;
        s.parse().map_err(|_| Error::NonCanonicalText)
    }
}

impl StrictHex for Address {
    fn from_strict_hex(s: &str) -> Result<Self, Error> {
        let parsed = match lower_hex(s) {
            Ok(()) => s.parse().ok(),
            Err(_) => Address::parse_checksummed(s, None).ok(),
        };
        parsed.ok_or(Error::NonCanonicalText)
    }
}

/// Serde `with` module for JSON fields of a [`StrictHex`] type ([DF-19]):
/// `#[serde(with = "protocol::ids::strict_hex")]`. It writes `0x` and lowercase hex.
pub mod strict_hex {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    use super::StrictHex;

    /// Writes the value with alloy's serde: `0x` and lowercase hex.
    pub fn serialize<T: Serialize, S: Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.serialize(serializer)
    }

    /// Reads a string in the one accepted form, see [`StrictHex`].
    pub fn deserialize<'de, T: StrictHex, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        T::from_strict_hex(&String::deserialize(deserializer)?).map_err(D::Error::custom)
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

    /// [DF-19] Only the hyphenated lowercase UUID is accepted, in text and in JSON.
    #[test]
    fn uuid7_accepts_only_hyphenated_lowercase() {
        for bad in [
            "0192F4A8-7B3C-7D2E-8F1A-3B4C5D6E7F80",          // uppercase
            "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7F80",          // one uppercase digit
            "0192f4a87b3c7d2e8f1a3b4c5d6e7f80",              // simple
            "urn:uuid:0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80", // URN
            "{0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80}",        // braced
        ] {
            assert_eq!(bad.parse::<Uuid7>(), Err(Error::NonCanonicalText), "{bad}");
            assert!(
                serde_json::from_value::<Uuid7>(bad.into()).is_err(),
                "{bad}"
            );
        }
    }

    /// [DF-18] External IDs are 1–128 printable ASCII bytes (0x21–0x7E).
    #[test]
    fn external_id_is_1_to_128_printable_ascii() {
        let printable: String = (0x21u8..=0x7e).map(char::from).collect();
        let ok = printable.repeat(2)[..128].to_owned();
        assert_eq!(ExternalId::try_from(ok.clone()).unwrap().as_str(), ok);
        assert_eq!(
            serde_json::from_value::<ExternalId>(ok.clone().into())
                .unwrap()
                .as_str(),
            ok
        );
        assert!(ExternalId::try_from("~".to_owned()).is_ok());
        for bad in [
            "a".repeat(129),
            "ی".repeat(128), // 128 characters, 256 bytes, not ASCII
            String::new(),
            "voter 1".to_owned(),
            "voter\0".to_owned(),
            "voter\u{202e}1".to_owned(), // right-to-left override
            "voter\u{7f}".to_owned(),    // DEL
            "é".to_owned(),
        ] {
            assert_eq!(
                ExternalId::try_from(bad.clone()),
                Err(Error::InvalidExternalId),
                "{bad:?}"
            );
            assert!(
                serde_json::from_value::<ExternalId>(bad.clone().into()).is_err(),
                "{bad:?}"
            );
        }
    }

    /// [DF-19] Hashes and byte strings are `0x` and lowercase hex; malformed and non-canonical hex
    /// is rejected.
    #[test]
    fn hex_is_0x_lowercase_and_other_forms_rejected() {
        let h = CoreInstanceId::repeat_byte(0xab);
        let text = format!("0x{}", "ab".repeat(32));
        assert_eq!(serde_json::to_value(h).unwrap(), text.as_str());
        assert_eq!(B256::from_strict_hex(&text), Ok(h));
        for bad in [
            format!("0x{}", "ab".repeat(31)),     // 31 bytes
            format!("0x{}a", "ab".repeat(31)),    // odd length
            format!("0x{}zz", "ab".repeat(31)),   // not hex
            format!("0x{}abab", "ab".repeat(31)), // 33 bytes
            format!("0x{}", "AB".repeat(32)),     // uppercase
            format!("0x{}aB", "ab".repeat(31)),   // one uppercase digit
            format!("0X{}", "ab".repeat(32)),     // uppercase prefix
            "ab".repeat(32),                      // no 0x
        ] {
            assert_eq!(
                B256::from_strict_hex(&bad),
                Err(Error::NonCanonicalText),
                "{bad}"
            );
        }
        assert_eq!(Bytes::from_strict_hex("0x"), Ok(Bytes::new()));
        assert_eq!(
            Bytes::from_strict_hex("0x0a1b"),
            Ok(Bytes::from(vec![0x0a, 0x1b]))
        );
        for bad in ["0x0A1B", "0a1b", "0x0g", "0x0a1"] {
            assert_eq!(
                Bytes::from_strict_hex(bad),
                Err(Error::NonCanonicalText),
                "{bad}"
            );
        }
    }

    /// [DF-19] Addresses are all lowercase, or mixed case with a valid EIP-55 checksum.
    #[test]
    fn address_is_lowercase_or_valid_eip55() {
        let a: Address = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
            .parse()
            .unwrap();
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            "0x5fbdb2315678afecb367f032d93f642f64180aa3"
        );
        for ok in [
            "0x5fbdb2315678afecb367f032d93f642f64180aa3",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3", // EIP-55
        ] {
            assert_eq!(Address::from_strict_hex(ok), Ok(a), "{ok}");
        }
        for bad in [
            "0x5FbDB2315678afecb367f032d93F642f64180aA3", // bad checksum
            "0x5FBDB2315678AFECB367F032D93F642F64180AA3", // all uppercase
            "5fbdb2315678afecb367f032d93f642f64180aa3",   // no 0x
            "5FbDB2315678afecb367f032d93F642f64180aa3",   // EIP-55 without 0x
            "0x5fbdb2315678afecb367f032d93f642f64180a",   // 19 bytes
        ] {
            assert_eq!(
                Address::from_strict_hex(bad),
                Err(Error::NonCanonicalText),
                "{bad}"
            );
        }
    }

    /// [DF-19] `strict_hex` reads only the accepted forms from JSON and writes `0x` lowercase.
    #[test]
    fn strict_hex_serde_rejects_other_forms() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Msg {
            #[serde(with = "strict_hex")]
            hash: B256,
            #[serde(with = "strict_hex")]
            address: Address,
            #[serde(with = "strict_hex")]
            data: Bytes,
        }
        let json = serde_json::json!({
            "hash": format!("0x{}", "ab".repeat(32)),
            "address": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
            "data": "0x0a1b",
        });
        let msg: Msg = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&msg).unwrap(), json);
        for (field, bad) in [
            ("hash", format!("0x{}", "AB".repeat(32))),
            ("hash", "ab".repeat(32)),
            (
                "address",
                "0x5FbDB2315678afecb367f032d93F642f64180aA3".to_owned(),
            ),
            ("data", "0x0A1B".to_owned()),
        ] {
            let mut j = json.clone();
            j[field] = bad.clone().into();
            assert!(serde_json::from_value::<Msg>(j).is_err(), "{field}: {bad}");
        }
    }
}
