//! Browser conformance for the local signing boundary (W1–W3).
#![cfg(target_arch = "wasm32")]

use alloy_primitives::B256;
use js_sys::{Reflect, Uint8Array};
use protocol::{credential::Credential, encoding::CredentialKind, sealed_secret::SealedSecret};
use signing::browser::{SigningKey, generate_keypair, registration_message};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const ELECTION: &str = "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80";
const PASS: &[u8] = b"host wrapping passphrase";

fn field(object: &JsValue, name: &str) -> Vec<u8> {
    Reflect::get(object, &name.into())
        .unwrap()
        .dyn_into::<Uint8Array>()
        .unwrap()
        .to_vec()
}

fn fails<T>(result: Result<T, JsValue>, code: &str) {
    let err = result.err().unwrap();
    assert!(err.is_instance_of::<js_sys::Error>());
    assert_eq!(Reflect::get(&err, &"code".into()).unwrap(), code);
}

/// [DF-09] [EL-02] [EL-04] [EL-05] [DF-17] [DF-21] Only the sealed form crosses the boundary.
#[wasm_bindgen_test]
#[ignore = "pending #47"]
fn local_round_trip() {
    for (name, kind) in [
        ("p256", CredentialKind::P256),
        ("secp256k1", CredentialKind::Secp256k1),
    ] {
        let pair = generate_keypair(name, "voter", PASS.to_vec()).unwrap();
        let spk = field(&pair, "spk");
        let sealed = field(&pair, "sealed_ssk");
        let credential = Credential::new(kind, &spk).unwrap();
        let key = SigningKey::unlock(&sealed, PASS.to_vec()).unwrap();
        let native =
            signing::SigningKey::unlock(&SealedSecret::from_bytes(&sealed).unwrap(), PASS).unwrap();
        assert_eq!(native.credential(), &credential);
        let msg =
            registration_message(&[9; 32], ELECTION, 2., "participant".into(), name, &spk).unwrap();
        let expected = signing::registration_message(
            B256::repeat_byte(9),
            ELECTION.parse().unwrap(),
            2,
            &"participant".to_owned().try_into().unwrap(),
            &credential,
        );
        assert_eq!(msg, expected.as_slice());
        let pop = key.prove_possession(&msg).unwrap();
        assert!(credential.verify_pop(expected, &pop));
        assert!(credential.verify_pop(B256::ZERO, &key.sign(&[0; 32]).unwrap()));
        fails(key.sign(&[0; 31]), "INVALID_DIGEST");
        fails(key.prove_possession(&[0; 33]), "INVALID_DIGEST");
        fails(
            SigningKey::unlock(&sealed, b"wrong".to_vec()),
            "UNSEALING_FAILED",
        );
        let mut altered = sealed;
        *altered.last_mut().unwrap() ^= 1;
        fails(
            SigningKey::unlock(&altered, PASS.to_vec()),
            "UNSEALING_FAILED",
        );
    }
}

/// [DF-09] [EL-04] Malformed inputs fail before signing or deriving a message.
#[wasm_bindgen_test]
#[ignore = "pending #47"]
fn invalid_inputs() {
    fails(
        generate_keypair("eoa", "voter", PASS.to_vec()),
        "UNSUPPORTED_KIND",
    );
    fails(
        generate_keypair("p256", "unknown", PASS.to_vec()),
        "INVALID_ROLE",
    );
    fails(generate_keypair("p256", "voter", vec![]), "INVALID_KEY");
    fails(SigningKey::unlock(&[], PASS.to_vec()), "UNSEALING_FAILED");
    for attempt in [1.5, -1., 4294967296., f64::NAN] {
        fails(
            registration_message(
                &[0; 32],
                ELECTION,
                attempt,
                "id".into(),
                "secp256k1",
                &[1; 20],
            ),
            "INVALID_REGISTRATION",
        );
    }
}
