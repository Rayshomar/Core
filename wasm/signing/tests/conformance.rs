//! Native signing conformance for the local backend (BA-12, ADR-0066).

use alloy_primitives::B256;
use protocol::encoding::{CredentialKind, reg_msg};
use protocol::ids::{ElectionId, ExternalId};
use protocol::merkle::Role;
use protocol::sealed_secret::{Kind, SealedSecret};
use signing::{SigningKey, generate_keypair, registration_message};

const PASS: &[u8] = b"local test passphrase";

/// [EL-02] [EL-04] [EL-05] [DF-17] [DF-20] [DF-21] Both SPKs sign the actual prehash.
#[test]
#[ignore = "pending #43"]
fn local_credentials_interoperate_with_core() {
    let election: ElectionId = "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80".parse().unwrap();
    let external = ExternalId::try_from("participant".to_owned()).unwrap();
    let instance = B256::repeat_byte(9);
    for kind in [CredentialKind::P256, CredentialKind::Secp256k1] {
        let (spk, sealed) = generate_keypair(kind, Role::Authority, PASS).unwrap();
        assert_eq!(spk.kind(), kind);
        let key = SigningKey::unlock(&sealed, PASS).unwrap();
        assert_eq!(key.credential(), &spk);
        assert_eq!(key.role(), Role::Authority);
        let msg = registration_message(instance, election, 2, &external, &spk);
        let expected = |attempt| {
            reg_msg(
                instance,
                election.bytes(),
                attempt,
                "participant",
                kind.into(),
                spk.value(),
            )
        };
        assert_eq!(msg, expected(2));
        let proof = key.prove_possession(msg).unwrap();
        assert!(spk.verify_pop(msg, &proof));
        assert!(!spk.verify_pop(expected(1), &proof));
        let digest = B256::repeat_byte(7);
        let sig = key.sign(digest).unwrap();
        assert!(spk.verify_pop(digest, &sig));
        assert!(!spk.verify_pop(msg, &sig));
        match kind {
            CredentialKind::P256 => assert_eq!(sig.len(), 64),
            CredentialKind::Secp256k1 => {
                assert_eq!(sig.len(), 65);
                assert!(matches!(sig[64], 27 | 28));
            }
            CredentialKind::Eoa => unreachable!(),
        }
    }
    assert!(generate_keypair(CredentialKind::Eoa, Role::Authority, PASS).is_err());
}

/// [DF-09] The sealed form alone restores the role and key. Reject tampering and wrong unlocks.
#[test]
#[ignore = "pending #43"]
fn keystore_authenticates_before_use() {
    let new = |pass: &[u8]| generate_keypair(CredentialKind::P256, Role::Voter, pass);
    assert!(new(b"").is_err());
    let (spk, sealed) = new(PASS).unwrap();
    assert_ne!(spk, new(PASS).unwrap().0);
    assert_eq!(sealed.header.kind, Kind::SigningKey);
    let bytes = sealed.to_bytes();
    let restored = SealedSecret::from_bytes(&bytes).unwrap();
    let key = SigningKey::unlock(&restored, PASS).unwrap();
    assert_eq!(key.credential(), &spk);
    assert_eq!(key.role(), Role::Voter);
    assert!(SigningKey::unlock(&restored, b"wrong").is_err());
    for i in [1, 2, 15, 31, 55, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[i] ^= 1;
        if let Ok(envelope) = SealedSecret::from_bytes(&changed) {
            assert!(SigningKey::unlock(&envelope, PASS).is_err());
        }
    }
}
