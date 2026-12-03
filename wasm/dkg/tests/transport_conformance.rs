//! Pending DKG transport conformance for key generation §§3–5 and ADR-0066 point 2.

mod common;

use alloy_primitives::hex;
use common::{session, sign};
use dkg::{
    Backend, Message, Params, State, dkg_blame, dkg_init, dkg_round, hpke, verify_round_zero,
};
use protocol::board::BROADCAST;
use protocol::encoding::{Address, B256, CredentialKind};
use protocol::signature::verify_pop;

// Only the signed approval round is needed to exercise the transport in a default build.
struct TransportFixture;

impl Backend for TransportFixture {
    fn backend_id(&self) -> &str {
        "transport-fixture/v1"
    }

    fn rounds(&self) -> u16 {
        1
    }

    fn messages_per_party(&self, round: u16, _party: u16) -> usize {
        usize::from(round == 0)
    }
}

/// [KG-08] [KG-09] [SM-20] [SM-27] The party's SSK binds its fresh ephemeral key and
/// each approved parameter. Altering one field at a time invalidates the original signature.
#[test]
#[ignore = "pending #39"]
fn round_zero_signs_the_ephemeral_key_and_every_parameter() {
    let (params, keys) = session(TransportFixture.backend_id());
    let (_, approval) = dkg_init(&params, &TransportFixture, 1, &|digest| {
        sign(&keys[0], digest)
    })
    .unwrap();
    assert_eq!(
        (approval.round, approval.from, approval.to),
        (0, 1, BROADCAST)
    );
    assert_eq!(approval.session_id, params.session_id);
    let key = approval.round_zero_key().unwrap();
    assert_ne!(key, [0; 32]);
    let check_signature = |message: &Message, params: &Params| {
        verify_pop(
            CredentialKind::Secp256k1,
            &params.parties[0].credential,
            message.signing_hash(params),
            &message.signature,
        )
    };
    assert!(check_signature(&approval, &params));
    assert!(verify_round_zero(&params, &approval).is_ok());

    let (_, again) = dkg_init(&params, &TransportFixture, 1, &|digest| {
        sign(&keys[0], digest)
    })
    .unwrap();
    assert_ne!(again.round_zero_key().unwrap(), key);
    let mut changed_key = approval.clone();
    changed_key.payload = again.payload;
    assert!(!check_signature(&changed_key, &params));
    assert!(verify_round_zero(&params, &changed_key).is_err());

    type Edit = (&'static str, fn(&mut Params));
    let edits: [Edit; 10] = [
        ("session ID", |p| p.session_id[0] ^= 1),
        ("backend ID", |p| p.backend_id.push('x')),
        ("TFHE parameter set", |p| p.tfhe_params.push('x')),
        ("party order", |p| p.parties.swap(1, 2)),
        ("threshold", |p| p.t = 3),
        ("CRS capacity", |p| p.crs_max_bits += 2),
        ("configuration hash", |p| p.config_hash[0] ^= 1),
        ("verifier set", |p| {
            p.verifier_policy.verifiers[2] = Address::repeat_byte(0xd3);
        }),
        ("quorum", |p| p.verifier_policy.q = 3),
        ("minimum counted", |p| p.verifier_policy.minCounted += 1),
    ];
    for (field, edit) in edits {
        let mut altered = params.clone();
        edit(&mut altered);
        let mut replay = approval.clone();
        replay.session_id = altered.session_id;
        assert!(!check_signature(&replay, &altered), "{field}");
        assert!(verify_round_zero(&altered, &replay).is_err(), "{field}");
    }
}

/// [KG-08] [KG-09] A round needs the expected parties' approvals for its own session.
/// Wrong routing, missing/duplicate senders and invalid signatures stop it even after restart.
#[test]
#[ignore = "pending #39"]
fn round_validation_survives_a_state_round_trip() {
    let (params, keys) = session(TransportFixture.backend_id());
    let (state, one) = dkg_init(&params, &TransportFixture, 1, &|digest| {
        sign(&keys[0], digest)
    })
    .unwrap();
    let (_, two) = dkg_init(&params, &TransportFixture, 2, &|digest| {
        sign(&keys[1], digest)
    })
    .unwrap();
    let (_, three) = dkg_init(&params, &TransportFixture, 3, &|digest| {
        sign(&keys[2], digest)
    })
    .unwrap();
    let messages = [one, two, three];
    let bytes = serde_json::to_vec(&state).unwrap();
    let restore = || serde_json::from_slice::<State>(&bytes).unwrap();
    let signer = |digest| sign(&keys[0], digest);
    assert!(dkg_round(&mut restore(), &TransportFixture, &messages, &signer).is_ok());
    assert!(dkg_round(&mut restore(), &TransportFixture, &messages[..2], &signer).is_err());
    let duplicate = [
        messages[0].clone(),
        messages[1].clone(),
        messages[1].clone(),
    ];
    assert!(dkg_round(&mut restore(), &TransportFixture, &duplicate, &signer).is_err());

    type Edit = (&'static str, fn(&mut Message));
    let edits: [Edit; 4] = [
        ("session", |m| m.session_id[0] ^= 1),
        ("round", |m| m.round = 1),
        ("sender", |m| m.from = 4),
        ("recipient", |m| m.to = 2),
    ];
    for (field, edit) in edits {
        let mut invalid = messages.clone();
        edit(&mut invalid[1]);
        invalid[1].signature = sign(&keys[1], invalid[1].signing_hash(&params));
        assert!(
            dkg_round(&mut restore(), &TransportFixture, &invalid, &signer).is_err(),
            "{field}"
        );
    }
    let mut invalid = messages;
    invalid[1].signature[0] ^= 1;
    assert!(dkg_round(&mut restore(), &TransportFixture, &invalid, &signer).is_err());
}

/// [KG-08] [KG-09] Authenticated conflicting approvals leave evidence against their sender.
#[test]
#[ignore = "pending #39"]
fn conflicting_signed_approvals_yield_attributable_evidence() {
    let (params, keys) = session(TransportFixture.backend_id());
    let (mut state, one) = dkg_init(&params, &TransportFixture, 1, &|digest| {
        sign(&keys[0], digest)
    })
    .unwrap();
    let (_, two) = dkg_init(&params, &TransportFixture, 2, &|digest| {
        sign(&keys[1], digest)
    })
    .unwrap();
    let (_, three) = dkg_init(&params, &TransportFixture, 3, &|digest| {
        sign(&keys[2], digest)
    })
    .unwrap();
    let (_, conflict) = dkg_init(&params, &TransportFixture, 2, &|digest| {
        sign(&keys[1], digest)
    })
    .unwrap();
    assert_ne!(two.payload, conflict.payload);
    assert!(verify_round_zero(&params, &conflict).is_ok());
    assert!(dkg_blame(&state).is_empty());
    assert!(
        dkg_round(
            &mut state,
            &TransportFixture,
            &[one, two, three, conflict.clone()],
            &|digest| { sign(&keys[0], digest) }
        )
        .is_err()
    );
    assert!(
        dkg_blame(&state)
            .iter()
            .any(|e| e.party == 2 && e.message == conflict)
    );
}

// OpenSSL 4.1 OSSL_HPKE, base mode, suite (0x0020, 0x0001, 0x0003).
// DeriveKeyPair uses IKM 00..1f for the receiver and 20..3f for the sender.
const SECRET: [u8; 32] = hex!("90f7a467df4ef97053ec2a47b6e619f632df9547bb009fd0bcc747909f1b7b54");
const PUBLIC: [u8; 32] = hex!("b1f1b840de7a3241b02748cf9b05b74dc8c5e8451298738817bd76aa8ebe8c2b");
const PLAINTEXT: &[u8] = b"independent HPKE sender";

/// [DF-08] Open a ciphertext with empty AAD from an independent RFC 9180 implementation.
#[test]
#[ignore = "pending #39"]
fn opens_independent_hpke_base_mode_fixture() {
    let cipher = hpke::Ciphertext {
        encapsulated_key: hex!("693658254630f73ad8da78fb331bf976cd42f90e0e9c9e83f40c51072a6f7417"),
        body: hex!(
            "23000d984c80619aae7e20a0f5184fe7207eee7f7a1ab6475ce9ea7f37ce812dd2e2c62f7ac2b2"
        )
        .into(),
    };
    assert_eq!(
        hpke::open(&SECRET, b"rayshomar conformance fixture", &cipher).unwrap(),
        PLAINTEXT
    );
}

/// [KG-09] [KG-19] [DF-08] The recipient's secret key and each context field are needed.
#[test]
#[ignore = "pending #39"]
fn hpke_authenticates_recipient_context_and_ciphertext() {
    let session = B256::repeat_byte(0x12);
    let info = hpke::dkg_info(session, 1, 2);
    let cipher = hpke::seal(&PUBLIC, &info, PLAINTEXT).unwrap();
    assert_eq!(hpke::open(&SECRET, &info, &cipher).unwrap(), PLAINTEXT);
    assert!(hpke::open(&[0x5b; 32], &info, &cipher).is_err());
    for (field, altered_info) in [
        ("session", hpke::dkg_info(B256::repeat_byte(0x13), 1, 2)),
        ("round", hpke::dkg_info(session, 2, 2)),
        ("recipient", hpke::dkg_info(session, 1, 3)),
    ] {
        assert!(
            hpke::open(&SECRET, &altered_info, &cipher).is_err(),
            "{field}"
        );
    }
    let mut altered = cipher.clone();
    altered.body[0] ^= 1;
    assert!(hpke::open(&SECRET, &info, &altered).is_err());
    let mut altered = cipher;
    altered.encapsulated_key[0] ^= 1;
    assert!(hpke::open(&SECRET, &info, &altered).is_err());
}
