//! Conformance tests, pending #33: the pluggable secret backend and its development backend
//! (BA-07 point 3, `src/Design.md` §8), with the Proposed rules of `rayshomar_core::secrets`.
//!
//! Keys and signatures come from Foundry, never from the code under test: Anvil's key 0 and
//! `test-vectors/signatures.json` (`contracts/script/signature-vectors.sh`, `vm.sign`).

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use alloy_primitives::{Address, B256, U256, hex};
use protocol::signature::{eth_signed_message_hash, recover};
use rayshomar_core::secrets::{
    BackendKind, DevBackend, Kek, KeyRef, OperatorSigner, SecretBackend, SecretConfig, SecretError,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../test-vectors/signatures.json");

/// Anvil's (and Hardhat's) account 0.
const ANVIL_KEY_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_ADDRESS_0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

/// The secp256k1 group order *n*, and *n* / 2.
const N: &str = "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const HALF_N: &str = "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";

/// The key `80 81 … 9f` of draft-irtf-cfrg-xchacha-03 §A.3.1, and another.
const KEK: &str = "0x808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const OTHER_KEK: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + Send + Sync + use<> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

fn key_ref(s: &str) -> KeyRef {
    s.parse().unwrap()
}

/// A fresh file under the test target directory.
fn temp_file(contents: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "secret-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, contents).unwrap();
    path
}

/// The signer of the key text `key`, held in the variable `KEY`.
async fn signer_from(key: &str) -> Result<Arc<dyn OperatorSigner>, SecretError> {
    DevBackend::from_lookup(lookup(&[("KEY", key)]))
        .signer(&key_ref("env:KEY"))
        .await
}

/// The KEK of the key text `key`, held in the variable `KEK`.
async fn kek_from(key: &str) -> Result<Arc<dyn Kek>, SecretError> {
    DevBackend::from_lookup(lookup(&[("KEK", key)]))
        .kek(&key_ref("env:KEK"))
        .await
}

fn vector_key(name: &str) -> String {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == name)
        .unwrap()["private_key"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn vector_case(section: &str, name: &str) -> Value {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    v[section]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

fn b256(v: &Value) -> B256 {
    B256::from_str(v.as_str().unwrap()).unwrap()
}

fn address(v: &Value) -> Address {
    Address::from_str(v.as_str().unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// Asserts that `text` holds no trace of the 64 hex digits of `key` (either case, any 16 of
/// them in a row).
fn assert_no_key_text(text: &str, key: &str) {
    let body = key.trim_start_matches("0x").to_lowercase();
    let lower = text.to_lowercase();
    for start in 0..=body.len().saturating_sub(16) {
        let window = &body[start..start + 16];
        assert!(!lower.contains(window), "`{window}` of the key in: {text}");
    }
}

/// Key references are `env:<VAR>` or `file:<path>`; anything else is refused (BA-07 point 3,
/// Proposed key-reference rule).
#[test]
#[ignore = "pending #33"]
fn key_refs_are_env_or_file() {
    assert_eq!(
        key_ref("env:OPERATOR_KEY"),
        KeyRef::Env("OPERATOR_KEY".into())
    );
    assert_eq!(
        key_ref("file:/run/secrets/kek"),
        KeyRef::File("/run/secrets/kek".into())
    );
    assert_eq!(key_ref("file:keys/kek"), KeyRef::File("keys/kek".into()));
    for bad in [
        "",
        "env:",
        "file:",
        "env",
        "ENV:X",
        "File:/x",
        " env:X",
        "vault:secret/kek",
        "OPERATOR_KEY",
    ] {
        assert!(KeyRef::from_str(bad).is_err(), "{bad:?}");
    }
}

/// `SECRET_BACKEND=dev` is the only backend until #69; `OPERATOR_KEY_REF` and `KEK_REF` are
/// optional key references, and every invalid variable is named (BA-07 point 3, Proposed
/// configuration rule).
#[test]
#[ignore = "pending #33"]
fn secret_config_reads_the_backend_and_the_refs() {
    let c = SecretConfig::from_lookup(lookup(&[
        ("SECRET_BACKEND", "dev"),
        ("OPERATOR_KEY_REF", "env:OPERATOR_KEY"),
        ("KEK_REF", "file:/run/secrets/kek"),
    ]))
    .unwrap();
    assert_eq!(c.backend, BackendKind::Dev);
    assert_eq!(c.operator_key_ref, Some(KeyRef::Env("OPERATOR_KEY".into())));
    assert_eq!(c.kek_ref, Some(KeyRef::File("/run/secrets/kek".into())));

    let c = SecretConfig::from_lookup(lookup(&[("SECRET_BACKEND", "dev")])).unwrap();
    assert_eq!((c.operator_key_ref, c.kek_ref), (None, None));

    let err = SecretConfig::from_lookup(lookup(&[("SECRET_BACKEND", "vault")])).unwrap_err();
    assert!(err.problems()[0].starts_with("SECRET_BACKEND:"), "{err}");

    let err = SecretConfig::from_lookup(lookup(&[
        ("SECRET_BACKEND", "dev"),
        ("OPERATOR_KEY_REF", "vault:x"),
        ("KEK_REF", "kek"),
    ]))
    .unwrap_err();
    let names: Vec<_> = err
        .problems()
        .iter()
        .map(|p| p.split(':').next().unwrap())
        .collect();
    assert_eq!(names, ["OPERATOR_KEY_REF", "KEK_REF"], "{err}");
}

/// The signer's address is the key's Ethereum address (BA-07 point 3: one signer interface for
/// the operator keys).
#[tokio::test]
#[ignore = "pending #33"]
async fn signer_address_matches_the_key() {
    let signer = signer_from(ANVIL_KEY_0).await.unwrap();
    assert_eq!(
        signer.address(),
        Address::from_str(ANVIL_ADDRESS_0).unwrap()
    );
    for (key, case) in [
        ("secp256k1", vector_case("secp256k1", "valid_v27")),
        ("eoa", vector_case("eip191", "valid")),
    ] {
        let signer = signer_from(&vector_key(key)).await.unwrap();
        assert_eq!(signer.address(), address(&case["account"]), "{key}");
    }
}

/// `sign_hash` signs the raw digest exactly as Foundry's `vm.sign` does (RFC 6979, low s,
/// `r‖s‖v`, v 27 or 28), and the signature recovers to the signer (BA-07 point 3, Proposed
/// signature rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn sign_hash_equals_the_foundry_vectors() {
    let signer = signer_from(&vector_key("secp256k1")).await.unwrap();
    for name in ["valid_v27", "valid_v28"] {
        let c = vector_case("secp256k1", name);
        let hash = b256(&c["hash"]);
        let sig = signer.sign_hash(hash).unwrap();
        assert_eq!(sig.as_slice(), bytes(&c["sig"]), "{name}");
        assert_eq!(recover(hash, &sig), Some(signer.address()), "{name}");
    }
}

/// `sign_eip191` signs `eth_signed_message_hash(hash)`, as board entries need (data formats §6),
/// exactly as Foundry does, and the signature recovers to the signer through that hash (BA-07
/// point 3, Proposed signature rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn sign_eip191_equals_the_foundry_vector() {
    let signer = signer_from(&vector_key("eoa")).await.unwrap();
    let c = vector_case("eip191", "valid");
    let hash = b256(&c["hash"]);
    assert_eq!(eth_signed_message_hash(hash), b256(&c["eth_signed_hash"]));
    let sig = signer.sign_eip191(hash).unwrap();
    assert_eq!(sig.as_slice(), bytes(&c["sig"]));
    assert_eq!(
        recover(eth_signed_message_hash(hash), &sig),
        Some(signer.address())
    );
    assert_ne!(recover(hash, &sig), Some(signer.address()));
}

/// Every signature has s ≤ n/2 and v ∈ {27, 28}, is deterministic, and recovers to the signer
/// (Proposed signature rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn signatures_are_low_s_deterministic_and_recover() {
    let half_n = U256::from_str(HALF_N).unwrap();
    let signer = signer_from(ANVIL_KEY_0).await.unwrap();
    let mut vs = Vec::new();
    for i in 0..64u8 {
        let hash = alloy_primitives::keccak256([i]);
        for (sig, digest) in [
            (signer.sign_hash(hash).unwrap(), hash),
            (
                signer.sign_eip191(hash).unwrap(),
                eth_signed_message_hash(hash),
            ),
        ] {
            assert!(U256::from_be_slice(&sig[32..64]) <= half_n, "{i}");
            assert!(matches!(sig[64], 27 | 28), "{i}");
            assert_eq!(recover(digest, &sig), Some(signer.address()), "{i}");
            vs.push(sig[64]);
        }
        assert_eq!(
            signer.sign_hash(hash).unwrap(),
            signer.sign_hash(hash).unwrap()
        );
    }
    // 128 signatures: both parities occur.
    assert!(vs.contains(&27) && vs.contains(&28));
}

/// A key is read from `env:` or `file:` as `0x` and 64 lowercase hex digits, a file allowing one
/// trailing newline; anything else, key 0 and keys ≥ n are refused, and no error shows the key
/// text (BA-07 point 3, `src/Design.md` §8 "Secrets … never appear in logs"; Proposed key rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn invalid_operator_keys_are_refused_without_echoing_them() {
    let body = ANVIL_KEY_0.trim_start_matches("0x");
    let n_plus_one = format!("0x{}", "f".repeat(64));
    let bad = [
        format!("0x{}", "0".repeat(64)),
        N.to_owned(),
        n_plus_one,
        format!("0x{}", body.to_uppercase()),
        format!("0X{body}"),
        body.to_owned(),
        format!("0x{}", &body[..62]),
        format!("0x{body}00"),
        format!(" {ANVIL_KEY_0}"),
        format!("{ANVIL_KEY_0} "),
        format!("0x{}g", &body[..63]),
        String::new(),
    ];
    for key in &bad {
        let err = signer_from(key).await.unwrap_err();
        let text = format!("{err} {err:?}");
        if key.len() > 20 {
            assert_no_key_text(&text, key);
        }
    }

    // Files: one trailing newline is allowed, two are not.
    let backend = DevBackend::from_lookup(lookup(&[]));
    let ok = temp_file(&format!("{ANVIL_KEY_0}\n"));
    let signer = backend.signer(&KeyRef::File(ok.clone())).await.unwrap();
    assert_eq!(
        signer.address(),
        Address::from_str(ANVIL_ADDRESS_0).unwrap()
    );
    let raw = temp_file(ANVIL_KEY_0);
    backend.signer(&KeyRef::File(raw)).await.unwrap();
    for contents in [format!("{ANVIL_KEY_0}\n\n"), format!("\n{ANVIL_KEY_0}")] {
        let err = backend
            .signer(&KeyRef::File(temp_file(&contents)))
            .await
            .unwrap_err();
        assert_no_key_text(&format!("{err} {err:?}"), ANVIL_KEY_0);
    }

    // Missing secrets.
    assert!(backend.signer(&key_ref("env:UNSET_KEY")).await.is_err());
    assert!(
        backend
            .signer(&KeyRef::File(ok.with_extension("missing")))
            .await
            .is_err()
    );
}

/// The KEK's text follows the same format; invalid ones are refused without echoing them
/// (BA-07 point 3, Proposed key rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn invalid_keks_are_refused_without_echoing_them() {
    let body = KEK.trim_start_matches("0x");
    for key in [
        format!("0x{}", body.to_uppercase()),
        body.to_owned(),
        format!("0x{}", &body[..62]),
        format!("0x{body}00"),
        format!("{KEK} "),
    ] {
        let err = kek_from(&key).await.unwrap_err();
        assert_no_key_text(&format!("{err} {err:?}"), &key);
    }
    for unavailable in ["env:UNSET_KEK", "file:/nonexistent/rayshomar/kek"] {
        assert!(
            DevBackend::from_lookup(lookup(&[]))
                .kek(&key_ref(unavailable))
                .await
                .is_err()
        );
    }
}

/// `wrap` then `unwrap` returns the plaintext, in the format `0x01 ‖ 24-byte nonce ‖ ciphertext
/// ‖ 16-byte tag`, and two wraps of one plaintext differ (fresh nonces) (BA-07 point 2–3,
/// Proposed wrap format).
#[tokio::test]
#[ignore = "pending #33"]
async fn wrap_round_trips_with_fresh_nonces() {
    let kek = kek_from(KEK).await.unwrap();
    for plaintext in [&b""[..], b"x", &[7u8; 1000]] {
        let wrapped = kek.wrap(plaintext, b"aad").unwrap();
        assert_eq!(wrapped.len(), 1 + 24 + plaintext.len() + 16);
        assert_eq!(wrapped[0], 0x01);
        assert_eq!(&*kek.unwrap(&wrapped, b"aad").unwrap(), plaintext);
    }
    let one = kek.wrap(b"core dsk share", b"aad").unwrap();
    let two = kek.wrap(b"core dsk share", b"aad").unwrap();
    assert_ne!(one, two);
    assert_ne!(one[1..25], two[1..25]);
}

/// `unwrap` reads the XChaCha20-Poly1305 vector of draft-irtf-cfrg-xchacha-03 §A.3.1 behind the
/// version byte and the nonce (ADR-0066 point 5's AEAD, Proposed wrap format).
#[tokio::test]
#[ignore = "pending #33"]
async fn unwrap_reads_the_xchacha_vector() {
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let wrapped = hex::decode(concat!(
        "01",
        "404142434445464748494a4b4c4d4e4f5051525354555657",
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        "c0875924c1c7987947deafd8780acf49",
    ))
    .unwrap();
    let kek = kek_from(KEK).await.unwrap();
    assert_eq!(&*kek.unwrap(&wrapped, &aad).unwrap(), plaintext);
}

/// `unwrap` fails on another AAD or KEK, on a flipped bit in the version, the nonce, the
/// ciphertext or the tag, on truncated, extended or empty input, and on an unknown version
/// (BA-07 point 2–3, Proposed wrap format).
#[tokio::test]
#[ignore = "pending #33"]
async fn unwrap_refuses_any_change() {
    let kek = kek_from(KEK).await.unwrap();
    let other = kek_from(OTHER_KEK).await.unwrap();
    let plaintext = [0x5au8; 50];
    let wrapped = kek.wrap(&plaintext, b"attempt-1").unwrap();
    let len = wrapped.len();

    assert!(kek.unwrap(&wrapped, b"attempt-2").is_err());
    assert!(kek.unwrap(&wrapped, b"").is_err());
    assert!(other.unwrap(&wrapped, b"attempt-1").is_err());

    // Version, first and last nonce byte, first and last ciphertext byte, first and last tag byte.
    for at in [0, 1, 24, 25, len - 17, len - 16, len - 1] {
        for bit in [0x01, 0x80] {
            let mut changed = wrapped.clone();
            changed[at] ^= bit;
            assert!(kek.unwrap(&changed, b"attempt-1").is_err(), "{at} {bit}");
        }
    }
    for cut in [len - 1, len - 16, 41, 40, 25, 1, 0] {
        assert!(kek.unwrap(&wrapped[..cut], b"attempt-1").is_err(), "{cut}");
    }
    let mut longer = wrapped.clone();
    longer.push(0);
    assert!(kek.unwrap(&longer, b"attempt-1").is_err());
    for version in [0x00, 0x02, 0xff] {
        let mut changed = wrapped.clone();
        changed[0] = version;
        assert!(kek.unwrap(&changed, b"attempt-1").is_err(), "{version}");
    }
    assert!(kek.unwrap(&wrapped, b"attempt-1").is_ok());
}

/// `kek_id` is `dev:` and 16 hex digits of SHA-256("rayshomar/kek-id/v1" ‖ KEK): stable for one
/// KEK, different for another, never the KEK's own hex (Proposed `kek_id` rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn kek_id_is_stable_distinct_and_not_the_key() {
    // SHA-256 computed with Python's hashlib.
    let id = kek_from(KEK).await.unwrap().kek_id();
    assert_eq!(id, "dev:d05b720da0a9454a");
    assert_eq!(kek_from(KEK).await.unwrap().kek_id(), id);
    let other = kek_from(OTHER_KEK).await.unwrap().kek_id();
    assert_eq!(other, "dev:974bf6a61a411f6c");
    assert_no_key_text(&id, KEK);
    assert_no_key_text(&other, OTHER_KEK);
}

/// `Debug` of the backend, a signer and a KEK shows no key text (`src/Design.md` §8 "Secrets …
/// never appear in logs").
#[tokio::test]
#[ignore = "pending #33"]
async fn debug_is_redacted() {
    let backend = DevBackend::from_lookup(lookup(&[("KEY", ANVIL_KEY_0), ("KEK", KEK)]));
    let signer = backend.signer(&key_ref("env:KEY")).await.unwrap();
    let kek = backend.kek(&key_ref("env:KEK")).await.unwrap();
    for text in [
        format!("{backend:?}"),
        format!("{signer:?}"),
        format!("{kek:?}"),
    ] {
        assert_no_key_text(&text, ANVIL_KEY_0);
        assert_no_key_text(&text, KEK);
    }
}
