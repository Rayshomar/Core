//! Conformance tests: the `signature` module against the vectors of `test-vectors/signatures.json`
//! (signed with Foundry's cheatcodes by `contracts/script/signature-vectors.sh`; every verdict
//! checked with the vendored OpenZeppelin libraries by `contracts/test/SignatureVectors.t.sol`).

use std::str::FromStr;

use protocol::encoding::{Address, B256, CredentialKind, FixedBytes, reg_msg};
use protocol::signature::{eth_signed_message_hash, recover, verify_p256, verify_pop};
use serde_json::Value;

const VECTORS: &str = include_str!("../../test-vectors/signatures.json");

fn cases(section: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(VECTORS).expect("valid JSON");
    let cases = v[section].as_array().expect(section).clone();
    assert!(!cases.is_empty(), "{section}");
    cases
}

fn bytes(v: &Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn b256(v: &Value) -> B256 {
    B256::from_str(v.as_str().expect("hex string")).expect("bytes32")
}

fn address(v: &Value) -> Address {
    Address::from_str(v.as_str().expect("hex string")).expect("address")
}

fn valid(c: &Value) -> bool {
    c["valid"].as_bool().expect("bool")
}

/// Checks a kind-1 section against [`verify_p256`].
fn check_p256(section: &str) {
    for c in cases(section) {
        let got = verify_p256(
            b256(&c["hash"]),
            &bytes(&c["public_key"]),
            &bytes(&c["sig"]),
        );
        assert_eq!(got, valid(&c), "{}", c["name"]);
    }
}

/// Checks `recovered` and the verdict of a section of 65-byte signatures over `hash_key`.
fn check_recover(section: &str, hash_key: &str) {
    for c in cases(section) {
        let got = recover(b256(&c[hash_key]), &bytes(&c["sig"]));
        let recovered = address(&c["recovered"]);
        assert_eq!(got.unwrap_or(Address::ZERO), recovered, "{}", c["name"]);
        assert_eq!(
            got == Some(address(&c["account"])),
            valid(&c),
            "{}",
            c["name"]
        );
    }
}

/// The `reg_msg` of a PoP case's fields.
fn reg_msg_of(c: &Value) -> B256 {
    reg_msg(
        b256(&c["core_instance_id"]),
        FixedBytes::<16>::from_str(c["election_id"].as_str().expect("hex string"))
            .expect("bytes16"),
        u32::try_from(c["attempt_no"].as_u64().expect("uint32")).expect("u32"),
        c["external_id"].as_str().expect("string"),
        u8::try_from(c["kind"].as_u64().expect("uint8")).expect("u8"),
        &bytes(&c["credential"]),
    )
}

/// [DF-21] Raw P-256 `r‖s` over the hash itself: valid signatures; high s, r or s zero or equal to
/// n, a wrong key or hash, a key off the curve, and 63, 65 or 0 bytes are rejected. At the bounds,
/// s = n/2 is accepted and n/2 + 1 is not, and a key with x ≥ p is rejected although its reduced
/// point is on the curve.
#[test]
fn p256_matches_openzeppelin_vectors() {
    check_p256("p256");
}

/// [EL-15] [DF-21] WebAuthn assertions: rejected without UP, without UV, with type
/// `webauthn.create`, or with the challenge of another hash; also with BS but not BE, a padded
/// challenge, a wrong challenge or type index, 36-byte authenticator data, high s, a wrong key,
/// changed client data, encodings `WebAuthn.tryDecodeAuth` refuses, and a type or challenge index
/// of 2²⁵⁶ − 1 (the type index one OpenZeppelin alone accepts, ADR-0072). Valid with BE / BS and
/// with the client data fields in another order. [DF-22] Trailing bytes or a moved client data
/// leave a valid assertion valid.
#[test]
fn webauthn_matches_openzeppelin_vectors() {
    check_p256("webauthn");
}

/// [DF-21] secp256k1 `r‖s‖v`: the signer for v 27 and 28; `None` for high s, r or s zero, r or
/// s = n, v 0, 1 or 29, and 64 or 66 bytes; at the bound, s = n/2 recovers and n/2 + 1 does not.
/// A zero address never matches.
#[test]
fn secp256k1_matches_openzeppelin_vectors() {
    check_recover("secp256k1", "hash");
}

/// [DF-21] EIP-191 `personal_sign` of a 32-byte hash: the prefixed hash, and recovery from it; a
/// signature of the unprefixed hash is rejected.
#[test]
fn eip191_matches_openzeppelin_vectors() {
    for c in cases("eip191") {
        let h = eth_signed_message_hash(b256(&c["hash"]));
        assert_eq!(h, b256(&c["eth_signed_hash"]), "{}", c["name"]);
    }
    check_recover("eip191", "eth_signed_hash");
}

/// [EL-05] Valid and invalid PoPs of every kind: kind 1 raw and WebAuthn, kind 2 over `reg_msg`
/// itself, kind 3 EIP-191; rejected for another external ID or kind, another key, a wrong
/// credential length, kind 2 with and kind 3 without the EIP-191 prefix. [EL-04] A PoP made for
/// the previous attempt is rejected for every kind.
#[test]
fn pop_matches_openzeppelin_vectors() {
    for c in cases("pop") {
        let kind = u8::try_from(c["kind"].as_u64().expect("uint8")).expect("u8");
        let kind = CredentialKind::try_from(kind).expect("kind");
        let got = verify_pop(
            kind,
            &bytes(&c["credential"]),
            reg_msg_of(&c),
            &bytes(&c["sig"]),
        );
        assert_eq!(got, valid(&c), "{}", c["name"]);
    }
}

/// [DF-17] Each PoP case's `reg_msg` is the `reg_msg` of its fields, so the PoP vectors exercise
/// the implemented encoding.
#[test]
fn pop_reg_msg_matches_its_fields() {
    for c in cases("pop") {
        assert_eq!(reg_msg_of(&c), b256(&c["reg_msg"]), "{}", c["name"]);
    }
}
