//! The development secret backend (`SECRET_BACKEND=dev`, BA-07 point 3): keys in environment
//! variables or files. For development and tests only.
//!
//! **Proposed** (until `src/Design.md` §8 states them, #33):
//! - An operator key or KEK is the text `0x` and 64 lowercase hex digits; a file may end with one
//!   newline. A secp256k1 key 0 or ≥ *n* is refused.
//! - Wrap format: `0x01 ‖ nonce (24 B, OS RNG) ‖ XChaCha20-Poly1305(KEK, nonce, aad, plaintext)`,
//!   the AEAD of ADR-0066 point 5.
//! - `kek_id` = `dev:` and the first 16 hex digits of SHA-256(`"rayshomar/kek-id/v1"` ‖ KEK).

use std::fmt;
use std::sync::Arc;

use alloy_primitives::{Address, B256, eip191_hash_message, hex};
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{BoxFuture, Kek, KeyRef, OperatorSigner, SecretBackend, SecretError};

/// The version byte that starts every wrapped secret.
const WRAP_VERSION: u8 = 0x01;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// The domain of `kek_id`.
const KEK_ID_DOMAIN: &[u8] = b"rayshomar/kek-id/v1";

/// Reads an environment variable.
type Lookup = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Loads keys from the environment (`env:`) or from files (`file:`). `Debug` shows no key.
pub struct DevBackend {
    lookup: Lookup,
}

impl DevBackend {
    /// Reads `env:` references from the process environment.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads `env:` references through `lookup`; [`DevBackend::from_env`] without global state.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            lookup: Box::new(lookup),
        }
    }

    /// The 32 key bytes `key` refers to: `0x` and 64 lowercase hex digits, a file allowing one
    /// trailing newline.
    fn key_bytes(&self, key: &KeyRef) -> Result<Zeroizing<[u8; 32]>, SecretError> {
        let unavailable = || SecretError::Unavailable(key.to_string());
        let mut text = Zeroizing::new(match key {
            KeyRef::Env(name) => (self.lookup)(name).ok_or_else(unavailable)?,
            KeyRef::File(path) => std::fs::read_to_string(path).map_err(|_| unavailable())?,
        });
        if matches!(key, KeyRef::File(_)) && text.ends_with('\n') {
            text.pop();
        }
        let digits = text
            .strip_prefix("0x")
            .ok_or(SecretError::InvalidKey("must start with `0x`"))?;
        if digits.len() != 64
            || !digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SecretError::InvalidKey(
                "must be `0x` and 64 lowercase hex digits",
            ));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(digits, bytes.as_mut_slice())
            .map_err(|_| SecretError::InvalidKey("must be `0x` and 64 lowercase hex digits"))?;
        Ok(bytes)
    }
}

impl SecretBackend for DevBackend {
    fn signer<'a>(
        &'a self,
        key: &'a KeyRef,
    ) -> BoxFuture<'a, Result<Arc<dyn OperatorSigner>, SecretError>> {
        Box::pin(async move {
            let bytes = self.key_bytes(key)?;
            // Refuses 0 and keys ≥ n; `SigningKey` zeroizes its scalar on drop.
            let key = SigningKey::from_slice(bytes.as_slice())
                .map_err(|_| SecretError::InvalidKey("not a secp256k1 private key (0 < k < n)"))?;
            let point = key.verifying_key().to_encoded_point(false);
            let address = Address::from_raw_public_key(&point.as_bytes()[1..]);
            Ok(Arc::new(DevSigner { key, address }) as Arc<dyn OperatorSigner>)
        })
    }

    fn kek<'a>(&'a self, key: &'a KeyRef) -> BoxFuture<'a, Result<Arc<dyn Kek>, SecretError>> {
        Box::pin(async move {
            let key = self.key_bytes(key)?;
            let digest = Sha256::new()
                .chain_update(KEK_ID_DOMAIN)
                .chain_update(key.as_slice())
                .finalize();
            let id = format!("dev:{}", hex::encode(&digest[..8]));
            Ok(Arc::new(DevKek { key, id }) as Arc<dyn Kek>)
        })
    }
}

impl fmt::Debug for DevBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevBackend").finish_non_exhaustive()
    }
}

/// A secp256k1 operator key held in memory.
struct DevSigner {
    key: SigningKey,
    address: Address,
}

impl OperatorSigner for DevSigner {
    fn address(&self) -> Address {
        self.address
    }

    fn sign_hash(&self, hash: B256) -> Result<[u8; 65], SecretError> {
        // RFC 6979 nonces; k256 normalizes s to the lower half and adjusts the recovery ID.
        let (sig, recid) = self
            .key
            .sign_prehash_recoverable(hash.as_slice())
            .map_err(|_| SecretError::Backend("signing failed".into()))?;
        // An x-reduced R (probability ~2⁻¹²⁸) has no Ethereum `v`.
        if recid.is_x_reduced() {
            return Err(SecretError::Backend("signing failed".into()));
        }
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + u8::from(recid.is_y_odd());
        Ok(out)
    }

    fn sign_eip191(&self, hash: B256) -> Result<[u8; 65], SecretError> {
        self.sign_hash(eip191_hash_message(hash))
    }
}

impl fmt::Debug for DevSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevSigner")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// A KEK held in memory, zeroized on drop.
struct DevKek {
    key: Zeroizing<[u8; 32]>,
    id: String,
}

impl Kek for DevKek {
    fn kek_id(&self) -> String {
        self.id.clone()
    }

    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        Ok(wrap_with_nonce(&self.key, &nonce.into(), plaintext, aad))
    }

    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let Some((&WRAP_VERSION, rest)) = wrapped.split_first() else {
            return Err(SecretError::Unwrap);
        };
        if rest.len() < NONCE_LEN + TAG_LEN {
            return Err(SecretError::Unwrap);
        }
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        // The cipher zeroizes its key copy on drop.
        XChaCha20Poly1305::new(self.key.as_ref().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad })
            .map(Zeroizing::new)
            .map_err(|_| SecretError::Unwrap)
    }
}

impl fmt::Debug for DevKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevKek")
            .field("kek_id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The wrap format with a given nonce, so the format can be pinned to a vector; `wrap` draws the
/// nonce from the OS RNG. Never call it with a nonce that is not fresh.
pub(crate) fn wrap_with_nonce(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let sealed = XChaCha20Poly1305::new(kek.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        // XChaCha20 only fails beyond 256 GiB of plaintext, far above any wrapped secret.
        .expect("XChaCha20-Poly1305 seals any plaintext below 256 GiB");
    [&[WRAP_VERSION][..], nonce, &sealed].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The XChaCha20-Poly1305 test vector of draft-irtf-cfrg-xchacha-03 §A.3.1.
    mod xchacha_a_3_1 {
        pub const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        pub const AAD: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        pub const CIPHERTEXT: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e";
        pub const TAG: &str = "c0875924c1c7987947deafd8780acf49";

        /// Key `80 81 … 9f`.
        pub fn key() -> [u8; 32] {
            std::array::from_fn(|i| 0x80 + i as u8)
        }

        /// Nonce `40 41 … 57`.
        pub fn nonce() -> [u8; 24] {
            std::array::from_fn(|i| 0x40 + i as u8)
        }
    }

    /// Wrap format (Proposed, `src/Design.md` §8 / BA-07 point 3): `0x01 ‖ nonce ‖ ciphertext ‖
    /// tag`, equal to the draft-irtf-cfrg-xchacha §A.3.1 vector with its key, nonce and AAD.
    #[test]
    fn wrap_with_nonce_is_the_xchacha_vector_after_version_and_nonce() {
        use xchacha_a_3_1::*;
        let wrapped = wrap_with_nonce(&key(), &nonce(), PLAINTEXT, &AAD);
        let expected = [
            vec![0x01],
            nonce().to_vec(),
            alloy_primitives::hex::decode(CIPHERTEXT).unwrap(),
            alloy_primitives::hex::decode(TAG).unwrap(),
        ]
        .concat();
        assert_eq!(wrapped, expected);
    }
}
