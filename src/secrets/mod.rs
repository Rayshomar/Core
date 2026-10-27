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
use std::time::Duration;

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
        match s.split_once(':') {
            Some(("env", name)) if !name.is_empty() => Ok(Self::Env(name.to_owned())),
            Some(("file", path)) if !path.is_empty() => Ok(Self::File(path.into())),
            _ => Err(SecretError::InvalidRef),
        }
    }
}

impl fmt::Display for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env(name) => write!(f, "env:{name}"),
            Self::File(path) => write!(f, "file:{}", path.display()),
        }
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
    ///
    /// `SECRET_BACKEND` is required, so a deployment states which backend it runs.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut problems = Vec::new();
        let backend = match lookup("SECRET_BACKEND").as_deref() {
            Some("dev") => Some(BackendKind::Dev),
            None => {
                problems.push("SECRET_BACKEND: is required (`dev` until #69)".to_owned());
                None
            }
            Some(_) => {
                problems
                    .push("SECRET_BACKEND: must be `dev` (the only backend until #69)".to_owned());
                None
            }
        };
        let mut key_ref = |name: &str| {
            lookup(name)?
                .parse()
                .map_err(|_| problems.push(format!("{name}: must be `env:<VAR>` or `file:<path>`")))
                .ok()
        };
        let operator_key_ref = key_ref("OPERATOR_KEY_REF");
        let kek_ref = key_ref("KEK_REF");
        match backend {
            Some(backend) if problems.is_empty() => Ok(Self {
                backend,
                operator_key_ref,
                kek_ref,
            }),
            _ => Err(ConfigError::new(problems)),
        }
    }

    /// The backend `SECRET_BACKEND` selects; warns that `dev` is for development only.
    pub fn backend(&self) -> Arc<dyn SecretBackend> {
        match self.backend {
            BackendKind::Dev => {
                tracing::warn!(
                    "SECRET_BACKEND=dev keeps keys in environment variables or files: \
                     for development and tests only"
                );
                Arc::new(DevBackend::from_env())
            }
        }
    }
}

/// How long a readiness check waits for the backend.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// The configured secrets, loaded once at start-up from their backend.
#[derive(Clone, Debug)]
pub struct Secrets {
    backend: Arc<dyn SecretBackend>,
    config: SecretConfig,
    /// The signer of `OPERATOR_KEY_REF`, if set.
    pub operator_signer: Option<Arc<dyn OperatorSigner>>,
    /// The KEK of `KEK_REF`, if set.
    pub kek: Option<Arc<dyn Kek>>,
}

impl Secrets {
    /// Loads every secret `config` refers to from `backend`, so an invalid or missing one stops
    /// start-up; errors name the variable and never carry secret material.
    pub async fn load(
        backend: Arc<dyn SecretBackend>,
        config: SecretConfig,
    ) -> Result<Self, ConfigError> {
        let mut problems = Vec::new();
        let mut operator_signer = None;
        if let Some(key) = &config.operator_key_ref {
            match backend.signer(key).await {
                Ok(signer) => operator_signer = Some(signer),
                Err(e) => problems.push(format!("OPERATOR_KEY_REF: {e}")),
            }
        }
        let mut kek = None;
        if let Some(key) = &config.kek_ref {
            match backend.kek(key).await {
                Ok(k) => kek = Some(k),
                Err(e) => problems.push(format!("KEK_REF: {e}")),
            }
        }
        if !problems.is_empty() {
            return Err(ConfigError::new(problems));
        }
        Ok(Self {
            backend,
            config,
            operator_signer,
            kek,
        })
    }

    /// One readiness check per configured secret (`operator_key`, `kek`): within 2 s the backend
    /// still serves it, and it is still the key loaded at start-up.
    pub async fn check(&self) -> Vec<(&'static str, bool)> {
        let mut checks = Vec::new();
        if let (Some(key), Some(loaded)) = (&self.config.operator_key_ref, &self.operator_signer) {
            let current = tokio::time::timeout(CHECK_TIMEOUT, self.backend.signer(key)).await;
            let ok = matches!(current, Ok(Ok(s)) if s.address() == loaded.address());
            checks.push(("operator_key", ok));
        }
        if let (Some(key), Some(loaded)) = (&self.config.kek_ref, &self.kek) {
            let current = tokio::time::timeout(CHECK_TIMEOUT, self.backend.kek(key)).await;
            let ok = matches!(current, Ok(Ok(k)) if k.kek_id() == loaded.kek_id());
            checks.push(("kek", ok));
        }
        checks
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_1: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
    const KEY_2: &str = "0x0000000000000000000000000000000000000000000000000000000000000002";

    fn config(operator_key_ref: Option<&str>, kek_ref: Option<&str>) -> SecretConfig {
        SecretConfig {
            backend: BackendKind::Dev,
            operator_key_ref: operator_key_ref.map(|r| r.parse().unwrap()),
            kek_ref: kek_ref.map(|r| r.parse().unwrap()),
        }
    }

    /// Start-up refuses an invalid or missing secret and names its variable.
    #[tokio::test]
    async fn load_names_each_failing_variable() {
        let backend = Arc::new(DevBackend::from_lookup(|name| {
            (name == "BAD").then(|| "0x00".to_owned())
        }));
        let err = Secrets::load(backend, config(Some("env:BAD"), Some("env:UNSET")))
            .await
            .unwrap_err();
        let names: Vec<_> = err
            .problems()
            .iter()
            .map(|p| p.split(':').next().unwrap())
            .collect();
        assert_eq!(names, ["OPERATOR_KEY_REF", "KEK_REF"], "{err}");
    }

    /// Readiness: one check per configured secret, failing once the backend no longer serves
    /// the key loaded at start-up.
    #[tokio::test]
    async fn check_reports_each_configured_secret() {
        let backend = Arc::new(DevBackend::from_lookup(|_| None));
        let none = Secrets::load(backend.clone(), config(None, None))
            .await
            .unwrap();
        assert!(none.check().await.is_empty());

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let (op, kek) = (
            dir.join(format!("rayshomar-check-operator-key-{pid}")),
            dir.join(format!("rayshomar-check-kek-{pid}")),
        );
        std::fs::write(&op, KEY_1).unwrap();
        std::fs::write(&kek, KEY_1).unwrap();
        let refs = config(
            Some(&format!("file:{}", op.display())),
            Some(&format!("file:{}", kek.display())),
        );
        let secrets = Secrets::load(backend, refs).await.unwrap();
        assert_eq!(
            secrets.check().await,
            [("operator_key", true), ("kek", true)]
        );

        std::fs::write(&op, KEY_2).unwrap();
        std::fs::remove_file(&kek).unwrap();
        assert_eq!(
            secrets.check().await,
            [("operator_key", false), ("kek", false)]
        );
        std::fs::remove_file(&op).unwrap();
    }
}
