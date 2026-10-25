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

use super::{BoxFuture, Kek, KeyRef, OperatorSigner, SecretBackend, SecretError};

/// Loads keys from the environment (`env:`) or from files (`file:`). `Debug` shows no key.
pub struct DevBackend {
    _todo: (),
}

impl DevBackend {
    /// Reads `env:` references from the process environment.
    pub fn from_env() -> Self {
        todo!("#33")
    }

    /// Reads `env:` references through `lookup`; [`DevBackend::from_env`] without global state.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        let _ = lookup;
        todo!("#33")
    }
}

impl SecretBackend for DevBackend {
    fn signer<'a>(
        &'a self,
        key: &'a KeyRef,
    ) -> BoxFuture<'a, Result<Arc<dyn OperatorSigner>, SecretError>> {
        let _ = key;
        todo!("#33")
    }

    fn kek<'a>(&'a self, key: &'a KeyRef) -> BoxFuture<'a, Result<Arc<dyn Kek>, SecretError>> {
        let _ = key;
        todo!("#33")
    }
}

impl fmt::Debug for DevBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("#33")
    }
}

/// The wrap format with a given nonce, so the format can be pinned to a vector; `wrap` draws the
/// nonce from the OS RNG. Never call it with a nonce that is not fresh.
#[allow(dead_code)] // shortcut: only the vector test calls it until #33's `wrap` does
pub(crate) fn wrap_with_nonce(
    kek: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let _ = (kek, nonce, plaintext, aad);
    todo!("#33")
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
    #[ignore = "pending #33"]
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
