//! Pending storage conformance for data formats §7 and ADR-0066 point 5.

use protocol::sealed_secret::{Error, KdfParams, Kind, MAX_CIPHERTEXT_LEN, SealedSecret};

const SHARE: &[u8] = b"example share bytes used only for this test";
const PASSPHRASE: &[u8] = b"correct sample passphrase";
const KDF: KdfParams = KdfParams {
    memory_kib: 19 * 1024,
    iterations: 2,
    parallelism: 1,
};
const KIND: Kind = Kind::DecryptionShare;

/// [DF-09] An envelope preserves its version, kind and KDF costs through storage and unlock.
#[test]
fn envelope_round_trips_its_header_and_secret() {
    let sealed = SealedSecret::seal(KIND, KDF, PASSPHRASE, SHARE).unwrap();
    let bytes = sealed.to_bytes();
    let restored = SealedSecret::from_bytes(&bytes).unwrap();
    assert_eq!(restored.header, sealed.header);
    assert_eq!(restored.header.version, 1);
    assert_eq!(restored.header.kind, KIND);
    assert_eq!(restored.header.kdf, KDF);
    assert_eq!(restored.open(KIND, PASSPHRASE).unwrap(), SHARE);
    assert!(restored.open(KIND, b"wrong passphrase").is_err());
    assert!(restored.open(Kind::SigningKey, PASSPHRASE).is_err());
}

/// [DF-09] Header fields and ciphertext are authenticated. Truncation and invalid costs fail.
#[test]
fn envelope_rejects_tampering_and_malformed_input() {
    let sealed = SealedSecret::seal(KIND, KDF, PASSPHRASE, SHARE).unwrap();
    let bytes = sealed.to_bytes();
    let open = |candidate: &[u8], kind| {
        SealedSecret::from_bytes(candidate).and_then(|sealed| sealed.open(kind, PASSPHRASE))
    };
    assert_eq!(open(&bytes, KIND).unwrap(), SHARE);
    for n in [0, 1, bytes.len() - 1] {
        assert!(open(&bytes[..n], KIND).is_err(), "truncated to {n}");
    }

    let mut wrong_version = sealed.clone();
    wrong_version.header.version += 1;
    assert!(open(&wrong_version.to_bytes(), KIND).is_err());
    let mut wrong_kind = sealed.clone();
    wrong_kind.header.kind = Kind::SigningKey;
    assert!(open(&wrong_kind.to_bytes(), Kind::SigningKey).is_err());
    let mut changed_cost = sealed.clone();
    changed_cost.header.kdf.iterations += 1;
    assert!(open(&changed_cost.to_bytes(), KIND).is_err());
    changed_cost.header.kdf.parallelism = 0;
    assert!(open(&changed_cost.to_bytes(), KIND).is_err());
    let mut corrupted = sealed;
    corrupted.ciphertext[0] ^= 1;
    assert!(open(&corrupted.to_bytes(), KIND).is_err());
}

/// [DF-09] A valid header cannot make the decoder copy or the unlock path stretch a
/// passphrase for an unsupported ciphertext body.
#[test]
fn envelope_rejects_oversized_body_before_unlock() {
    let mut sealed = SealedSecret::seal(KIND, KDF, PASSPHRASE, SHARE).unwrap();
    sealed.ciphertext.resize(MAX_CIPHERTEXT_LEN + 1, 0);
    assert_eq!(
        SealedSecret::from_bytes(&sealed.to_bytes()).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(sealed.open(KIND, PASSPHRASE).err(), Some(Error::TooLarge));
}
