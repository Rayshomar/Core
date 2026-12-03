//! Pending development backend decryption interface ([KG-14], [TD-01]).

use dkg::insecure_dev::PublicOutputs;
use protocol::sealed_secret::SealedSecret;
use protocol::{encoding::B256, fhe::ElectionContext};

/// Development decryption error interface.
#[derive(Debug)]
pub enum Error {
    /// Invalid TFHE tally entry ([DF-01], [DF-02]).
    Ciphertext(protocol::fhe::Error),
}

/// Serialized entries of the cipher tally and their session context ([DF-01], [DF-02]).
#[derive(Clone, Copy)]
pub struct Tally<'a> {
    /// Attempt-specific DKG session identifier.
    pub session: B256,
    /// Expected TFHE parameters and tally width.
    pub context: &'a ElectionContext,
    /// Cipher tally entries in result order.
    pub entries: &'a [Vec<u8>],
}

/// A party's share and its public proof.
#[derive(Clone)]
pub struct Partial {
    /// Party index.
    pub party: u16,
    /// Partial decryption.
    pub share: Vec<u8>,
    /// Signature over the bound partial.
    pub proof: Vec<u8>,
}

/// Uses a party's sealed share to sign a partial for this tally.
pub fn partial_decrypt(
    _sealed_dsk: &SealedSecret,
    _passphrase: &[u8],
    _tally: Tally<'_>,
    _sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<Partial, Error> {
    todo!("pending #39")
}

/// Verifies the share and proof using only public data.
pub fn verify_partial(
    _verification_key: &[u8],
    _party: u16,
    _tally: Tally<'_>,
    _partial: &Partial,
) -> bool {
    todo!("pending #39")
}

/// Recovers the plaintext tally from at least the threshold of distinct valid partials.
pub fn combine(
    _public: &PublicOutputs,
    _threshold: u8,
    _tally: Tally<'_>,
    _partials: &[Partial],
) -> Result<Vec<u64>, Error> {
    todo!("pending #39")
}
