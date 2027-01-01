//! Local SPK generation, proof of possession and signing (BA-12, ADR-0066).

#[cfg(target_arch = "wasm32")]
pub mod browser;

use alloy_primitives::{B256, Bytes, keccak256};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use protocol::credential::Credential;
use protocol::encoding::{CredentialKind, reg_msg};
use protocol::ids::{ElectionId, ExternalId};
use protocol::merkle::Role;
use protocol::sealed_secret::{self, Kind, SealedSecret};
use zeroize::Zeroizing;

/// Errors never include key material or the passphrase.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The requested curve, role, scalar or passphrase is invalid.
    #[error("invalid local signing key or empty passphrase")]
    InvalidKey,
    /// The platform could not produce random key material.
    #[error("randomness unavailable")]
    Randomness,
    /// The envelope could not be created or authenticated.
    #[error(transparent)]
    Envelope(#[from] sealed_secret::Error),
    /// The curve implementation could not sign this digest.
    #[error("signing failed")]
    Signing,
}

enum Secret {
    P256(p256::ecdsa::SigningKey),
    Secp256k1(k256::ecdsa::SigningKey),
}

/// An unlocked local key. The scalar stays inside the zeroizing curve implementation.
pub struct SigningKey {
    credential: Credential,
    role: Role,
    secret: Secret,
}

/// Generate an SPK and passphrase-protected SSK [EL-02] [DF-09].
/// The authenticated plaintext is kind, role and the 32-byte big-endian scalar.
pub fn generate_keypair(
    kind: CredentialKind,
    role: Role,
    passphrase: &[u8],
) -> Result<(Credential, SealedSecret), Error> {
    if passphrase.is_empty() || kind == CredentialKind::Eoa {
        return Err(Error::InvalidKey);
    }
    let mut bytes = Zeroizing::new([0u8; 34]);
    bytes[0] = kind.into();
    bytes[1] = role.into();
    // Rejection sample a nonzero scalar in the selected curve's range.
    loop {
        getrandom::fill(&mut bytes[2..]).map_err(|_| Error::Randomness)?;
        if let Ok(key) = SigningKey::decode(&bytes[..]) {
            let sealed =
                SealedSecret::seal(Kind::SigningKey, Default::default(), passphrase, &bytes[..])?;
            return Ok((key.credential, sealed));
        }
    }
}

/// Bind the local credential to this participant and attempt [EL-04] [DF-17].
pub fn registration_message(
    instance: B256,
    election: ElectionId,
    attempt_no: u32,
    external: &ExternalId,
    spk: &Credential,
) -> B256 {
    reg_msg(
        instance,
        election.bytes(),
        attempt_no,
        external.as_str(),
        spk.kind().into(),
        spk.value(),
    )
}

impl SigningKey {
    /// Authenticate a signing envelope before interpreting its contents [DF-09].
    pub fn unlock(sealed: &SealedSecret, passphrase: &[u8]) -> Result<Self, Error> {
        if passphrase.is_empty() || sealed.ciphertext.len() != 34 + 16 {
            return Err(Error::InvalidKey);
        }
        let bytes = Zeroizing::new(sealed.open(Kind::SigningKey, passphrase)?);
        Self::decode(&bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let kind = CredentialKind::try_from(bytes[0]).map_err(|_| Error::InvalidKey)?;
        let role = Role::try_from(bytes[1]).map_err(|_| Error::InvalidKey)?;
        let scalar = &bytes[2..];
        let (secret, spk) = match kind {
            CredentialKind::P256 => {
                let key =
                    p256::ecdsa::SigningKey::from_slice(scalar).map_err(|_| Error::InvalidKey)?;
                let point = key.verifying_key().to_encoded_point(false);
                (
                    Secret::P256(key),
                    Credential::new(kind, &point.as_bytes()[1..]),
                )
            }
            CredentialKind::Secp256k1 => {
                let key =
                    k256::ecdsa::SigningKey::from_slice(scalar).map_err(|_| Error::InvalidKey)?;
                let point = key.verifying_key().to_encoded_point(false);
                let hash = keccak256(&point.as_bytes()[1..]);
                (Secret::Secp256k1(key), Credential::new(kind, &hash[12..]))
            }
            CredentialKind::Eoa => return Err(Error::InvalidKey),
        };
        Ok(Self {
            credential: spk.map_err(|_| Error::InvalidKey)?,
            role,
            secret,
        })
    }

    /// The public credential derived from the unlocked key.
    pub fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Role fixed at generation and protected by the envelope.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Sign the current registration message [EL-04] [EL-05].
    pub fn prove_possession(&self, message: B256) -> Result<Bytes, Error> {
        self.sign(message)
    }

    /// Sign the supplied digest directly, with low s and Ethereum v for kind 2 [DF-21].
    pub fn sign(&self, digest: B256) -> Result<Bytes, Error> {
        match &self.secret {
            Secret::P256(key) => {
                let sig: p256::ecdsa::Signature = key
                    .sign_prehash(digest.as_slice())
                    .map_err(|_| Error::Signing)?;
                Ok(sig.normalize_s().unwrap_or(sig).to_bytes().to_vec().into())
            }
            Secret::Secp256k1(key) => {
                let (sig, id) = key
                    .sign_prehash_recoverable(digest.as_slice())
                    .map_err(|_| Error::Signing)?;
                if id.to_byte() > 1 {
                    return Err(Error::Signing);
                }
                let mut bytes = sig.to_bytes().to_vec();
                bytes.push(27 + id.to_byte());
                Ok(bytes.into())
            }
        }
    }
}
