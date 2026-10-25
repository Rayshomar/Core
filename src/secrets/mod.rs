//! The pluggable secret backend (`src/Design.md` §8, BA-07 point 3): one interface for the
//! operator signers and the KEK of Core's DSK share, whichever store holds them. The development
//! backend is [`dev`]; Vault, cloud KMS and HSM adapters come later (#69).
//!
//! **Proposed** (until `src/Design.md` §8 states them, #33):
//! - `SECRET_BACKEND` selects the backend; `dev` is the only value until #69. `OPERATOR_KEY_REF`
//!   and `KEK_REF` are optional [`KeyRef`]s (per-chain operator keys come with `CHAINS`).
//! - An [`OperatorSigner`] signs a 32-byte digest as Ethereum does: 65 bytes `r‖s‖v`, `v` 27 or
//!   28, low `s`, deterministic nonces (RFC 6979). [`OperatorSigner::sign_eip191`] signs the
//!   digest's `eth_signed_message_hash`, as board entries need (data formats §6).
//! - A [`Kek`] wraps secrets with associated data and returns them in [`Zeroizing`] buffers.
//! - A [`SecretError`] never carries secret material.

pub mod dev;

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use zeroize::Zeroizing;

use crate::config::ConfigError;

pub use dev::DevBackend;

/// The future a [`SecretBackend`] returns; boxed, so the trait is usable as `Arc<dyn …>`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A store of operator keys and KEKs. `Debug` never shows secret material.
pub trait SecretBackend: Send + Sync + fmt::Debug {
    /// Loads the secp256k1 operator key `key` refers to.
    fn signer<'a>(
        &'a self,
        key: &'a KeyRef,
    ) -> BoxFuture<'a, Result<Arc<dyn OperatorSigner>, SecretError>>;

    /// Loads the key-encryption key `key` refers to.
    fn kek<'a>(&'a self, key: &'a KeyRef) -> BoxFuture<'a, Result<Arc<dyn Kek>, SecretError>>;
}

/// An operator account's signing key (secp256k1). `Debug` never shows the key.
pub trait OperatorSigner: Send + Sync + fmt::Debug {
    /// The account's address.
    fn address(&self) -> Address;

    /// Signs the raw digest `hash`: `r‖s‖v`, `v` 27 or 28, low `s`, RFC 6979.
    fn sign_hash(&self, hash: B256) -> Result<[u8; 65], SecretError>;

    /// Signs `eth_signed_message_hash(hash)` (EIP-191 `personal_sign` of 32 bytes), as
    /// [`sign_hash`](Self::sign_hash) does.
    fn sign_eip191(&self, hash: B256) -> Result<[u8; 65], SecretError>;
}

/// A key-encryption key. `Debug` never shows the key.
pub trait Kek: Send + Sync + fmt::Debug {
    /// A stable public identifier of this KEK, stored next to what it wraps.
    fn kek_id(&self) -> String;

    /// Encrypts `plaintext`, binding `aad`, under a fresh random nonce.
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError>;

    /// Decrypts what [`wrap`](Self::wrap) returned with the same `aad`; any change fails.
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError>;
}

/// Where a secret lives (`OPERATOR_KEY_REF`, `KEK_REF`). **Proposed:** `env:<VAR>` or
/// `file:<path>`, with a non-empty name or path; anything else is refused. The reference itself
/// is not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRef {
    /// `env:<VAR>`: the environment variable `VAR`.
    Env(String),
    /// `file:<path>`: the file at `path`.
    File(PathBuf),
}

impl FromStr for KeyRef {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, SecretError> {
        let _ = s;
        todo!("#33")
    }
}

/// Which secret backend runs (`SECRET_BACKEND`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendKind {
    /// `dev`: [`DevBackend`], development and tests only.
    Dev,
}

/// The secret backend's configuration.
#[derive(Clone, Debug)]
pub struct SecretConfig {
    /// `SECRET_BACKEND`.
    pub backend: BackendKind,
    /// `OPERATOR_KEY_REF`, if set.
    pub operator_key_ref: Option<KeyRef>,
    /// `KEK_REF`, if set.
    pub kek_ref: Option<KeyRef>,
}

impl SecretConfig {
    /// Reads and validates `SECRET_BACKEND`, `OPERATOR_KEY_REF` and `KEK_REF`; errors name the
    /// variable.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let _ = lookup;
        todo!("#33")
    }
}

/// Why a secret could not be loaded or used. Never carries secret material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretError {
    /// The reference is neither `env:<VAR>` nor `file:<path>`.
    #[error("invalid key reference")]
    InvalidRef,
    /// The variable is unset or the file cannot be read; holds the reference, not the secret.
    #[error("secret not available: {0}")]
    Unavailable(String),
    /// The secret's text is not a valid key; says why without quoting it.
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),
    /// Unwrapping failed: wrong KEK or AAD, a changed or truncated input, an unknown version.
    #[error("unwrap failed")]
    Unwrap,
    /// The backend failed otherwise.
    #[error("secret backend error: {0}")]
    Backend(String),
}
