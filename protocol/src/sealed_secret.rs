//! The versioned passphrase envelope ([DF-09]).

/// Pending sealed-secret error interface.
#[derive(Debug)]
pub struct Error;

/// The kind of secret in an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A signing secret.
    SigningKey,
    /// A decryption key share.
    DecryptionShare,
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

/// Passphrase-protected envelope ([DF-09]).
#[derive(Clone)]
pub struct SealedSecret {
    /// Authenticated envelope metadata.
    pub header: Header,
    /// Ciphertext and its authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedSecret {
    /// Seals a secret with a passphrase ([DF-09]).
    pub fn seal(
        _kind: Kind,
        _kdf: KdfParams,
        _passphrase: &[u8],
        _secret: &[u8],
    ) -> Result<Self, Error> {
        todo!("pending #39")
    }

    /// Opens an envelope of the expected kind ([DF-09]).
    pub fn open(&self, _expected_kind: Kind, _passphrase: &[u8]) -> Result<Vec<u8>, Error> {
        todo!("pending #39")
    }

    /// Encodes an envelope for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        todo!("pending #39")
    }

    /// Parses a stored envelope.
    pub fn from_bytes(_bytes: &[u8]) -> Result<Self, Error> {
        todo!("pending #39")
    }
}
