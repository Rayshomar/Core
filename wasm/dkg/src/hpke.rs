//! HPKE transport for DKG point-to-point payloads ([DF-08], [KG-09], [KG-19]).

use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use rand::{SeedableRng, rngs::StdRng};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::Error;

pub use protocol::encoding::dkg_hpke_info as dkg_info;

type Kem = X25519HkdfSha256;
type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

const ENCAPSULATED_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// The encapsulated key and encrypted payload.
#[derive(Clone)]
pub struct Ciphertext {
    /// Encapsulated X25519 key.
    pub encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
    /// Authenticated ciphertext including its tag.
    pub body: Vec<u8>,
}

impl Ciphertext {
    /// DKG private message bytes: the 32-byte encapsulated key followed by the body.
    pub fn into_payload(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ENCAPSULATED_KEY_LEN + self.body.len());
        bytes.extend_from_slice(&self.encapsulated_key);
        bytes.extend(self.body);
        bytes
    }

    pub(crate) fn from_payload(payload: &[u8]) -> Result<Self, Error> {
        let (encapsulated_key, body) = payload
            .split_first_chunk()
            .filter(|(_, body)| body.len() >= TAG_LEN)
            .ok_or(Error::InvalidPayload)?;
        Ok(Self {
            encapsulated_key: *encapsulated_key,
            body: body.to_vec(),
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize, ZeroizeOnDrop)]
pub(crate) struct SecretKey([u8; 32]);

impl SecretKey {
    pub(crate) fn generate() -> Result<(Self, [u8; 32]), Error> {
        let (secret, public) = Kem::derive_keypair(&entropy()?[..]);
        let mut key = Self([0; 32]);
        secret.write_exact(&mut key.0);
        Ok((key, public.to_bytes().into()))
    }

    pub(crate) fn open(&self, info: &[u8], ciphertext: &Ciphertext) -> Result<Vec<u8>, Error> {
        open(&self.0, info, ciphertext)
    }
}

fn entropy() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(&mut seed[..]).map_err(|_| Error::Randomness)?;
    Ok(seed)
}

pub(crate) fn valid_public_key(key: &[u8; 32]) -> bool {
    // X25519 clamps the fixed public scalar. A low-order input produces an all-zero result,
    // including equivalent noncanonical encodings accepted by X25519.
    x25519_dalek::x25519([0; 32], *key) != [0; 32]
}

/// Encrypts under the RFC 9180 base-mode suite of [DF-08], using empty associated data.
pub fn seal(recipient: &[u8; 32], info: &[u8], payload: &[u8]) -> Result<Ciphertext, Error> {
    let recipient =
        <Kem as hpke::Kem>::PublicKey::from_bytes(recipient).map_err(|_| Error::Hpke)?;
    let (encapsulated_key, body) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &recipient,
        info,
        payload,
        &[],
        &mut StdRng::from_seed(*entropy()?),
    )
    .map_err(|_| Error::Hpke)?;
    Ok(Ciphertext {
        encapsulated_key: encapsulated_key.to_bytes().into(),
        body,
    })
}

/// Authenticates and opens a payload for the recipient under [DF-08].
pub fn open(secret: &[u8; 32], info: &[u8], ciphertext: &Ciphertext) -> Result<Vec<u8>, Error> {
    let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(secret).map_err(|_| Error::Hpke)?;
    let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(&ciphertext.encapsulated_key)
        .map_err(|_| Error::Hpke)?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &secret,
        &encapped,
        info,
        &ciphertext.body,
        &[],
    )
    .map_err(|_| Error::Hpke)
}
