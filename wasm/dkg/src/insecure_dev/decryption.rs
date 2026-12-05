//! Native dealer-based tally decryption for local development and tests ([KG-14], [TD-01]).

use std::collections::HashSet;

use alloy_primitives::keccak256;
use alloy_sol_types::{SolType, SolValue, sol_data};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use protocol::board::{BROADCAST, verify_party_digest};
use protocol::encoding::{B256, Party, session_id};
use protocol::fhe::{
    self, BallotShape, ElectionContext, ObjectKind, crs_max_bits, read_development_client_key,
    read_tally_entry,
};
use protocol::sealed_secret::{self, Kind, SealedSecret};
use tfhe::integer::{ClientKey, RadixCiphertext};
use zeroize::Zeroizing;

use crate::MAX_DKG_SIGNATURE_BYTES;

use super::{
    NONCE_LEN, PublicOutputs, SHARE_LEN, TAG_LEN, VerificationKey, check_public_outputs,
    client_key_aad, field_mul, share_commitment,
};

type TallyDigest = (
    sol_data::String,
    sol_data::String,
    sol_data::Uint<8>,
    sol_data::FixedBytes<32>,
    sol_data::FixedBytes<32>,
    sol_data::FixedBytes<32>,
    sol_data::Array<sol_data::FixedBytes<32>>,
);

/// Development decryption failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid TFHE tally entry ([DF-01], [DF-02]).
    #[error("invalid TFHE tally entry")]
    Ciphertext(#[source] fhe::Error),
    /// The sealed share could not be opened.
    #[error("could not open the sealed share")]
    Unseal(#[from] sealed_secret::Error),
    /// The share has an invalid encoding or belongs to another session.
    #[error("invalid sealed share for the tally session")]
    InvalidShare,
    /// The tally is empty or has a session different from its election context.
    #[error("invalid tally context")]
    InvalidTally,
    /// The supplied threshold or number of partials is invalid.
    #[error("invalid threshold or insufficient distinct partials")]
    Threshold,
    /// The partial failed verification or a party supplied more than one partial.
    #[error("invalid or duplicate partial from party {0}")]
    InvalidPartial(u16),
    /// The DKG output hashes differ from the expected election hashes.
    #[error(transparent)]
    PublicOutputs(#[from] crate::Error),
    /// The encrypted client key had an invalid length or failed authentication.
    #[error("could not authenticate the development client key")]
    EncryptedKey,
    /// The authenticated client key failed TFHE decoding or conformance ([DF-01], [DF-02]).
    #[error("invalid TFHE client key")]
    ClientKey(#[source] fhe::Error),
}

/// Serialized entries of the cipher tally and their session context ([DF-01], [DF-02]).
///
/// Hosts obtain this context and tally from the approved election and check the decryption
/// window and tally attestations before requesting a partial (BA-22).
#[derive(Clone, Copy)]
pub struct Tally<'a> {
    /// Attempt-specific DKG session identifier.
    pub session: B256,
    /// Expected TFHE parameters, artifact hashes and tally width.
    pub context: &'a ElectionContext,
    /// Cipher tally entries in result order.
    pub entries: &'a [Vec<u8>],
    /// Ballot shape approved by the election configuration ([TD-10]).
    pub shape: &'a BallotShape,
    /// Whether the approved election includes one invalid-count entry ([TD-10]).
    pub report_invalid: bool,
}

impl Tally<'_> {
    fn digest(self) -> Result<B256, Error> {
        let ctx = self.context;
        if self.session != session_id(ctx.chain_id, ctx.bbsc_address)
            || crs_max_bits(ctx.tfhe_params, self.shape).is_err()
            || self.entries.len() != self.shape.0.len() + usize::from(self.report_invalid)
        {
            return Err(Error::InvalidTally);
        }
        let limit = ObjectKind::Ciphertext.size_limit();
        let entry_hashes = self
            .entries
            .iter()
            .map(|entry| {
                if entry.len() as u64 > limit {
                    return Err(Error::Ciphertext(fhe::Error::TooLarge));
                }
                Ok(keccak256(entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(keccak256(TallyDigest::abi_encode_params(&(
            "rayshomar/insecure-dev/tally/v1",
            ctx.tfhe_params.id(),
            ctx.tally_width,
            ctx.ek_hash,
            ctx.evk_hash,
            ctx.crs_hash,
            entry_hashes,
        ))))
    }

    fn read_entry(self, entry: &[u8]) -> Result<RadixCiphertext, Error> {
        // The width table is the set of supported tally FheUints in ballot types §1.2.
        macro_rules! read_widths {
            ($($width:literal => $id:ident),+ $(,)?) => {
                match self.context.tally_width {
                    $($width => read_tally_entry::<tfhe::$id>(self.context, entry)
                        .map(|value| value.into_raw_parts().0),)+
                    _ => Err(fhe::Error::NotConformant),
                }
            };
        }
        read_widths!(
            2 => FheUint2Id, 4 => FheUint4Id, 6 => FheUint6Id, 8 => FheUint8Id,
            10 => FheUint10Id, 12 => FheUint12Id, 14 => FheUint14Id, 16 => FheUint16Id,
            24 => FheUint24Id, 32 => FheUint32Id, 40 => FheUint40Id, 48 => FheUint48Id,
            56 => FheUint56Id, 64 => FheUint64Id,
        )
        .map_err(Error::Ciphertext)
    }
}

/// A party's public development share and signature ([TD-01], ADR-0066).
#[derive(Clone)]
pub struct Partial {
    /// One-based party index.
    pub party: u16,
    /// The dealer's 32-byte Shamir share.
    pub share: Vec<u8>,
    /// Party signature over the session, party, tally and share commitment.
    pub proof: Vec<u8>,
}

/// Opens the sealed share for the session, validates each tally entry and signs its binding
/// to the share ([TD-01], [DF-01], [DF-02]). The signer uses the party credential from DKG.
/// Call this only for the tally authorized by the election's attestation gate (BA-22).
pub fn partial_decrypt(
    sealed_dsk: &SealedSecret,
    passphrase: &[u8],
    tally: Tally<'_>,
    sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<Partial, Error> {
    let digest = tally.digest()?;
    if sealed_dsk.ciphertext.len() != 32 + 2 + SHARE_LEN + TAG_LEN {
        return Err(Error::InvalidShare);
    }
    let secret = Zeroizing::new(sealed_dsk.open(Kind::DecryptionShare, passphrase)?);
    let (session, rest) = secret
        .split_first_chunk::<32>()
        .ok_or(Error::InvalidShare)?;
    let (party, share) = rest.split_first_chunk::<2>().ok_or(Error::InvalidShare)?;
    let party = u16::from_be_bytes(*party);
    if session != tally.session.as_slice()
        || party == 0
        || party == BROADCAST
        || share.len() != SHARE_LEN
    {
        return Err(Error::InvalidShare);
    }
    tally
        .entries
        .iter()
        .try_for_each(|entry| tally.read_entry(entry).map(drop))?;

    let commitment = share_commitment(tally.session, party, share);
    let proof = sign(partial_hash(tally.session, party, digest, commitment));
    if proof.len() > MAX_DKG_SIGNATURE_BYTES {
        return Err(Error::InvalidPartial(party));
    }
    Ok(Partial {
        party,
        share: share.to_vec(),
        proof,
    })
}

fn partial_hash(session: B256, party: u16, tally_digest: B256, commitment: B256) -> B256 {
    keccak256(
        (
            "rayshomar/insecure-dev/partial/v1",
            session,
            party,
            tally_digest,
            commitment,
        )
            .abi_encode_params(),
    )
}

/// Verifies a partial's signature and share commitment against its ceremony verification key
/// and the exact ordered tally bytes ([TD-01]). The caller supplies the approved public key for
/// the party. Verification hashes public data and needs no TFHE operations.
pub fn verify_partial(
    verification_key: &[u8],
    party: u16,
    tally: Tally<'_>,
    partial: &Partial,
) -> bool {
    partial.proof.len() <= MAX_DKG_SIGNATURE_BYTES
        && tally.digest().is_ok_and(|digest| {
            verify_binding(verification_key, party, tally.session, digest, partial)
        })
}

fn verify_binding(
    verification_key: &[u8],
    party: u16,
    session: B256,
    digest: B256,
    partial: &Partial,
) -> bool {
    // Five ABI head words, a length word, and at most two words for a P-256 credential.
    if verification_key.len() > 8 * 32
        || party == 0
        || party == BROADCAST
        || partial.party != party
        || partial.share.len() != SHARE_LEN
    {
        return false;
    }
    let Ok((vk_session, vk_party, kind, credential, commitment)) =
        VerificationKey::abi_decode_params_validate(verification_key)
    else {
        return false;
    };
    if vk_session != session
        || vk_party != party
        || commitment != share_commitment(session, party, &partial.share)
    {
        return false;
    }
    let signer = Party {
        leaf: B256::ZERO,
        kind,
        credential,
    };
    verify_party_digest(
        &signer,
        partial_hash(session, party, digest, commitment),
        &partial.proof,
    )
}

/// Revalidates every supplied partial against the ceremony outputs, enforces distinct parties,
/// and decrypts the tally using the threshold from the approved DKG parameters
/// ([TD-01], [KG-14], [DF-01], [DF-02]).
pub fn combine(
    public: &PublicOutputs,
    threshold: u8,
    tally: Tally<'_>,
    partials: &[Partial],
) -> Result<Vec<u64>, Error> {
    let threshold = usize::from(threshold);
    let parties = public.verification_keys.len();
    if threshold < 2 || partials.len() < threshold || partials.len() > parties {
        return Err(Error::Threshold);
    }
    if let Some(partial) = partials
        .iter()
        .find(|partial| partial.proof.len() > MAX_DKG_SIGNATURE_BYTES)
    {
        return Err(Error::InvalidPartial(partial.party));
    }
    let digest = tally.digest()?;
    let mut seen = HashSet::with_capacity(partials.len());
    for partial in partials {
        let party = partial.party;
        let vk = party
            .checked_sub(1)
            .and_then(|i| public.verification_keys.get(usize::from(i)))
            .ok_or(Error::InvalidPartial(party))?;
        if !seen.insert(party) || !verify_binding(vk, party, tally.session, digest, partial) {
            return Err(Error::InvalidPartial(party));
        }
    }

    let ctx = tally.context;
    check_public_outputs(public, [ctx.ek_hash, ctx.evk_hash, ctx.crs_hash])?;
    let key = interpolate_key(&partials[..threshold]);
    let client = open_client_key(&public.backend_data, &key, tally)?;
    tally
        .entries
        .iter()
        .map(|entry| {
            let entry = tally.read_entry(entry)?;
            Ok(client.decrypt_radix(&entry))
        })
        .collect()
}

fn open_client_key(
    bytes: &[u8],
    key: &[u8; SHARE_LEN],
    tally: Tally<'_>,
) -> Result<ClientKey, Error> {
    let overhead = (NONCE_LEN + TAG_LEN) as u64;
    let len = bytes.len() as u64;
    if len <= overhead || len > overhead + ObjectKind::ClientKey.size_limit() {
        return Err(Error::EncryptedKey);
    }
    let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
    let secret = XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &client_key_aad(tally.session),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::EncryptedKey)?;
    read_development_client_key(tally.context.tfhe_params, &secret).map_err(Error::ClientKey)
}

fn interpolate_key(partials: &[Partial]) -> Zeroizing<[u8; SHARE_LEN]> {
    let mut key = Zeroizing::new([0; SHARE_LEN]);
    // Evaluate the Lagrange interpolant at zero, reusing each party's weight for all 16 words.
    // The verified party indices are nonzero and distinct, so each denominator is nonzero.
    for (i, partial) in partials.iter().enumerate() {
        let mut numerator = 1;
        let mut denominator = 1;
        for (j, other) in partials.iter().enumerate() {
            if i != j {
                numerator = field_mul(numerator, other.party);
                denominator = field_mul(denominator, partial.party ^ other.party);
            }
        }
        let weight = field_mul(numerator, field_inverse(denominator));
        let (words, _) = key.as_chunks_mut::<2>();
        let (share_words, _) = partial.share.as_chunks::<2>();
        for (output, share) in words.iter_mut().zip(share_words) {
            let term = field_mul(weight, u16::from_be_bytes(*share)).to_be_bytes();
            output[0] ^= term[0];
            output[1] ^= term[1];
        }
    }
    key
}

fn field_inverse(mut base: u16) -> u16 {
    // For nonzero x in GF(2^16), x^(2^16 - 2) is its inverse.
    let mut inverse = 1;
    let mut exponent = u16::MAX - 1;
    while exponent > 0 {
        if exponent & 1 != 0 {
            inverse = field_mul(inverse, base);
        }
        base = field_mul(base, base);
        exponent >>= 1;
    }
    inverse
}
