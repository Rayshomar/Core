//! Browser bindings for local credentials (BA-12, ADR-0064).
use super::{Credential, CredentialKind, Error, Role, SealedSecret};
use alloy_primitives::B256;
use js_sys::{Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn error(code: &str, message: &str) -> JsValue {
    let err = js_sys::Error::new(message);
    let _ = Reflect::set(&err, &"code".into(), &code.into());
    err.into()
}

fn kind(name: &str) -> Result<CredentialKind, JsValue> {
    match name {
        "p256" => Ok(CredentialKind::P256),
        "secp256k1" => Ok(CredentialKind::Secp256k1),
        _ => Err(error("UNSUPPORTED_KIND", "Expected p256 or secp256k1")),
    }
}

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
export interface LocalKeyPair {
    spk: Uint8Array;
    sealed_ssk: Uint8Array;
}
"#;

#[derive(serde::Serialize)]
struct LocalKeyPair {
    #[serde(with = "serde_wasm_bindgen::preserve")]
    spk: Uint8Array,
    #[serde(with = "serde_wasm_bindgen::preserve")]
    sealed_ssk: Uint8Array,
}

/// Generate and seal a local key [EL-02] [DF-09]. Use p256 or secp256k1
/// and voter or authority. The caller clears its own passphrase buffer.
#[wasm_bindgen(unchecked_return_type = "LocalKeyPair")]
pub fn generate_keypair(
    kind_name: &str,
    role: &str,
    passphrase: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let passphrase = Zeroizing::new(passphrase);
    let role = match role {
        "voter" => Role::Voter,
        "authority" => Role::Authority,
        _ => return Err(error("INVALID_ROLE", "Expected voter or authority")),
    };
    let (spk, sealed) =
        super::generate_keypair(kind(kind_name)?, role, &passphrase).map_err(|e| match e {
            Error::InvalidKey => error("INVALID_KEY", "A passphrase is required"),
            Error::Randomness | Error::Envelope(protocol::sealed_secret::Error::Randomness) => {
                error("RANDOMNESS_UNAVAILABLE", "Secure randomness unavailable")
            }
            _ => error("SEALING_FAILED", "Cannot seal signing key"),
        })?;
    serde_wasm_bindgen::to_value(&LocalKeyPair {
        spk: spk.value().into(),
        sealed_ssk: sealed.to_bytes().as_slice().into(),
    })
    .map_err(|_| error("ENCODING_FAILED", "Cannot encode key pair"))
}

/// Compute the registration digest [EL-04] [DF-17] using a 32-byte Core
/// instance ID, canonical UUIDv7 election ID and raw public credential.
#[wasm_bindgen]
pub fn registration_message(
    instance: &[u8],
    election: &str,
    attempt: f64,
    external: String,
    kind_name: &str,
    spk: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let invalid = || error("INVALID_REGISTRATION", "Invalid registration fields");
    if f64::from(attempt as u32) != attempt {
        return Err(invalid());
    }
    Ok(super::registration_message(
        B256::try_from(instance).map_err(|_| invalid())?,
        election.parse().map_err(|_| invalid())?,
        attempt as u32,
        &external.try_into().map_err(|_| invalid())?,
        &Credential::new(kind(kind_name)?, spk).map_err(|_| invalid())?,
    )
    .to_vec())
}

/// Opaque local signing key. Call free() when finished.
#[wasm_bindgen]
pub struct SigningKey(super::SigningKey);

fn digest(bytes: &[u8]) -> Result<B256, JsValue> {
    B256::try_from(bytes).map_err(|_| error("INVALID_DIGEST", "Expected a 32-byte digest"))
}

#[wasm_bindgen]
impl SigningKey {
    /// Authenticate a sealed key [DF-09]. Clear the host passphrase after use.
    #[wasm_bindgen]
    pub fn unlock(sealed: &[u8], passphrase: Vec<u8>) -> Result<SigningKey, JsValue> {
        let passphrase = Zeroizing::new(passphrase);
        let failed = || error("UNSEALING_FAILED", "Cannot unlock signing key");
        let sealed = SealedSecret::from_bytes(sealed).map_err(|_| failed())?;
        super::SigningKey::unlock(&sealed, &passphrase)
            .map(Self)
            .map_err(|_| failed())
    }

    /// Sign a 32-byte registration message [EL-04] [EL-05].
    #[wasm_bindgen]
    pub fn prove_possession(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0
            .prove_possession(digest(message)?)
            .map(|sig| sig.to_vec())
            .map_err(|_| error("SIGNING_FAILED", "Cannot sign registration"))
    }

    /// Sign a 32-byte digest directly [DF-21].
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0
            .sign(digest(message)?)
            .map(|sig| sig.to_vec())
            .map_err(|_| error("SIGNING_FAILED", "Cannot sign digest"))
    }
}
