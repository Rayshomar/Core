//! HPKE transport for DKG point-to-point payloads ([DF-08], [KG-09], [KG-19]).

use protocol::encoding::B256;

use crate::Error;

/// The encapsulated key and encrypted payload.
#[derive(Clone)]
pub struct Ciphertext {
    /// Encapsulated X25519 key.
    pub encapsulated_key: [u8; 32],
    /// Authenticated ciphertext including its tag.
    pub body: Vec<u8>,
}

/// The HPKE context binding for a DKG point-to-point payload ([KG-19]).
pub fn dkg_info(_session: B256, _round: u16, _recipient: u16) -> Vec<u8> {
    todo!("pending #39")
}

/// Encrypts under the RFC 9180 suite of [DF-08].
pub fn seal(_recipient: &[u8; 32], _info: &[u8], _payload: &[u8]) -> Result<Ciphertext, Error> {
    todo!("pending #39")
}

/// Authenticates and opens a payload for the recipient under [DF-08].
pub fn open(_secret: &[u8; 32], _info: &[u8], _ciphertext: &Ciphertext) -> Result<Vec<u8>, Error> {
    todo!("pending #39")
}
