//! The versioned passphrase envelope ([DF-09]).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const VERSION: u16 = 1;
const HEADER_LEN: usize = 15;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = HEADER_LEN + SALT_LEN + NONCE_LEN;
/// Maximum ciphertext body accepted by the version 1 sealed-secret envelope ([DF-09]).
pub const MAX_CIPHERTEXT_LEN: usize = 1024 * 1024;

/// Failure to encode, decode or authenticate a sealed secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed or unsupported header or body.
    Format,
    /// Ciphertext exceeds the supported envelope size.
    TooLarge,
    /// Argon2id parameters outside the supported bounds.
    Kdf,
    /// The operating system could not supply randomness.
    Randomness,
    /// Encryption or authentication failed.
    Authentication,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Format => "invalid sealed-secret format",
            Self::TooLarge => "sealed-secret ciphertext is too large",
            Self::Kdf => "unsupported sealed-secret KDF parameters",
            Self::Randomness => "sealed-secret randomness unavailable",
            Self::Authentication => "sealed-secret authentication failed",
        })
    }
}

impl std::error::Error for Error {}

/// The kind of secret in an envelope.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A signing secret.
    SigningKey = 1,
    /// A decryption key share.
    DecryptionShare = 2,
}

/// Argon2id costs stored in the envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of iterations.
    pub iterations: u32,
    /// Number of lanes.
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    fn argon2(self) -> Result<Argon2<'static>, Error> {
        // Check costs from storage before Argon2id can allocate or start computing.
        if !(19 * 1024..=256 * 1024).contains(&self.memory_kib)
            || !(2..=10).contains(&self.iterations)
            || !(1..=4).contains(&self.parallelism)
        {
            return Err(Error::Kdf);
        }
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::Kdf)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Version and kind authenticated with the KDF parameters ([DF-09]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Envelope version.
    pub version: u16,
    /// Kind of the encrypted secret.
    pub kind: Kind,
    /// Argon2id parameters used to derive the wrapping key.
    pub kdf: KdfParams,
}

impl Header {
    fn encode(self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2] = self.kind as u8;
        bytes[3..7].copy_from_slice(&self.kdf.memory_kib.to_be_bytes());
        bytes[7..11].copy_from_slice(&self.kdf.iterations.to_be_bytes());
        bytes[11..15].copy_from_slice(&self.kdf.parallelism.to_be_bytes());
        bytes
    }
}

/// Passphrase-protected envelope ([DF-09]).
#[derive(Clone)]
pub struct SealedSecret {
    /// Authenticated envelope metadata.
    pub header: Header,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    /// Ciphertext and its authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedSecret {
    /// Seals a secret with a passphrase ([DF-09]).
    pub fn seal(
        kind: Kind,
        kdf: KdfParams,
        passphrase: &[u8],
        secret: &[u8],
    ) -> Result<Self, Error> {
        if secret.len() > MAX_CIPHERTEXT_LEN - TAG_LEN {
            return Err(Error::TooLarge);
        }
        let mut sealed = Self {
            header: Header {
                version: VERSION,
                kind,
                kdf,
            },
            salt: [0; SALT_LEN],
            nonce: [0; NONCE_LEN],
            ciphertext: Vec::new(),
        };
        getrandom::fill(&mut sealed.salt).map_err(|_| Error::Randomness)?;
        getrandom::fill(&mut sealed.nonce).map_err(|_| Error::Randomness)?;
        sealed.ciphertext = sealed
            .cipher(passphrase)?
            .encrypt(
                XNonce::from_slice(&sealed.nonce),
                Payload {
                    msg: secret,
                    aad: &sealed.header.encode(),
                },
            )
            .map_err(|_| Error::Authentication)?;
        Ok(sealed)
    }

    /// Opens an envelope of the expected kind ([DF-09]).
    pub fn open(&self, expected_kind: Kind, passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        if self.ciphertext.len() > MAX_CIPHERTEXT_LEN {
            return Err(Error::TooLarge);
        }
        if self.header.version != VERSION
            || self.header.kind != expected_kind
            || self.ciphertext.len() < TAG_LEN
        {
            return Err(Error::Format);
        }
        self.cipher(passphrase)?
            .decrypt(
                XNonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &self.header.encode(),
                },
            )
            .map_err(|_| Error::Authentication)
    }

    /// Encodes an envelope for storage ([DF-09]).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PREFIX_LEN + self.ciphertext.len());
        bytes.extend_from_slice(&self.header.encode());
        bytes.extend_from_slice(&self.salt);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.ciphertext);
        bytes
    }

    /// Parses a stored envelope, checking the header and KDF costs without stretching a passphrase.
    /// Authenticate the result with [`Self::open`] before using it ([DF-09]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > PREFIX_LEN + MAX_CIPHERTEXT_LEN {
            return Err(Error::TooLarge);
        }
        let (header, body) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(Error::Format)?;
        let (salt, body) = body.split_first_chunk::<SALT_LEN>().ok_or(Error::Format)?;
        let (nonce, ciphertext) = body.split_first_chunk::<NONCE_LEN>().ok_or(Error::Format)?;
        if header[..2] != VERSION.to_be_bytes() || ciphertext.len() < TAG_LEN {
            return Err(Error::Format);
        }
        let kind = match header[2] {
            1 => Kind::SigningKey,
            2 => Kind::DecryptionShare,
            _ => return Err(Error::Format),
        };
        let kdf = KdfParams {
            memory_kib: u32::from_be_bytes(header[3..7].try_into().expect("4 bytes")),
            iterations: u32::from_be_bytes(header[7..11].try_into().expect("4 bytes")),
            parallelism: u32::from_be_bytes(header[11..15].try_into().expect("4 bytes")),
        };
        kdf.argon2()?;
        Ok(Self {
            header: Header {
                version: VERSION,
                kind,
                kdf,
            },
            salt: *salt,
            nonce: *nonce,
            ciphertext: ciphertext.to_vec(),
        })
    }

    fn cipher(&self, passphrase: &[u8]) -> Result<XChaCha20Poly1305, Error> {
        let kdf = self.header.kdf.argon2()?;
        let mut key = Zeroizing::new([0; 32]);
        let mut blocks = Zeroizing::new(vec![Block::default(); kdf.params().block_count()]);
        kdf.hash_password_into_with_memory(
            passphrase,
            &self.salt,
            key.as_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| Error::Kdf)?;
        Ok(XChaCha20Poly1305::new(Key::from_slice(key.as_ref())))
    }
}
