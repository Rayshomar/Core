//! Dealer-based key generation for local development and tests ([KG-14], BA-06).
//! The dealer holds the full client key during generation. The exception to KG-01–KG-05
//! is specified in key generation §7 and ADR-0066.

use crate::{
    ArtifactFetcher, ArtifactRef, Backend, BackendAdvance, Error, Finalized, Message, Outgoing,
    Params, Received, State,
};
use alloy_primitives::keccak256;
use alloy_sol_types::{SolType, SolValue, sol_data};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use protocol::board::{BROADCAST, DkgMessage};
use protocol::encoding::{B256, BlobRef, Party, valid_ipfs_authority};
use protocol::fhe::{MAX_BALLOT_BLOCKS, ObjectKind, TfheParams, safe_serialize};
use protocol::sealed_secret::{KdfParams, Kind, SealedSecret};
use tfhe::zk::CompactPkeCrs;
use tfhe::{ClientKey, CompactPublicKey, ServerKey};
use zeroize::Zeroizing;

pub use crate::{PublicOutputs, check_public_outputs};
/// Development backend's finalization result, through the shared interface.
pub type Output = Finalized;

pub mod decryption;

const ID: &str = crate::INSECURE_DEV_BACKEND_ID;
const DEALER_ROUND: u16 = crate::INSECURE_DEV_DEALER_ROUND;
const SHARE_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

type VerificationKey = (
    sol_data::FixedBytes<32>,
    sol_data::Uint<16>,
    sol_data::Uint<8>,
    sol_data::Bytes,
    sol_data::FixedBytes<32>,
);

/// Development-only dealer backend.
pub struct InsecureDev;

impl InsecureDev {
    /// Identifier in a frozen board configuration.
    pub const ID: &str = ID;

    /// Limit used by the board before it encodes an admitted message ([KG-10], [DF-05]).
    pub fn message_limit(round: u16, recipient: u16, parties: usize) -> usize {
        match (round, recipient) {
            (0, BROADCAST) => crate::MAX_ROUND_ZERO_PAYLOAD_BYTES,
            (DEALER_ROUND, BROADCAST) => {
                (ObjectKind::Ek.size_limit()
                    + ObjectKind::Crs.size_limit()
                    + ObjectKind::ClientKey.size_limit()) as usize
                    + 2_048
                    + NONCE_LEN
                    + TAG_LEN
                    + 4 * 4
                    + parties * 32
            }
            (DEALER_ROUND, _) => 32 + SHARE_LEN + TAG_LEN,
            _ => 0,
        }
    }

    /// Whether this message is the development dealer's public round output.
    pub fn is_public_broadcast(entry: &DkgMessage) -> bool {
        entry.round == DEALER_ROUND && entry.to == BROADCAST && entry.leaf.is_zero()
    }

    /// [KG-17] Reconstruct the public transcript without a party snapshot. The caller
    /// supplies all slots in round, sender and recipient order, authenticated with
    /// [`crate::BoardMessages`]. Private ciphertexts are never opened by the auditor.
    pub fn replay_public(
        params: &Params,
        messages: &[Message],
        fetch: &ArtifactFetcher<'_>,
    ) -> Result<(PublicOutputs, B256), Error> {
        let n = params.parties.len();
        if params.backend_id != ID || messages.len() != 2 * n + 1 {
            return Err(Error::MissingMessages);
        }
        let commitment = crate::message::bounded_approval(params)?.commitment();
        let mut approvals = Vec::with_capacity(n);
        let mut slots = messages.iter();
        for round in 0..Self.rounds() {
            for from in 1..=u16::try_from(n).map_err(|_| Error::InvalidParameters)? {
                for to in crate::round_recipients(params, &Self, round, from)? {
                    let m = slots.next().ok_or(Error::MissingMessages)?;
                    if (m.session_id, m.round, m.from, m.to) != (params.session_id, round, from, to)
                    {
                        return Err(Error::UnexpectedMessage);
                    }
                    if round == 0 {
                        approvals.push(m.signing_hash_with_commitment(commitment));
                    } else if to != BROADCAST
                        && m.payload.len() != Self::message_limit(round, to, n)
                    {
                        return Err(Error::InvalidPayload);
                    }
                }
            }
        }
        let public = messages.last().ok_or(Error::MissingMessages)?;
        let output = DealerPayload::parse(&public.payload, n)?;
        let evk = fetch(&output.evk)?;
        if !output.evk.matches(&evk) {
            return Err(Error::PublicOutputMismatch("EvK"));
        }
        Ok((
            output.public(params, evk),
            transcript_hash(params.session_id, approvals, public),
        ))
    }

    /// Reconstructs EK, CRS and ordered VKs from the verified signed inline dealer entry
    /// ([KG-13], [DF-05]). The caller authenticates the log and checks the published references.
    pub fn replay_inline_keys(
        entry: &DkgMessage,
        parties: &[Party],
        storage_strategy: u8,
    ) -> Result<Vec<Vec<u8>>, Error> {
        if !matches!(storage_strategy, 1 | 2)
            || !Self::is_public_broadcast(entry)
            || !entry.has_valid_data(storage_strategy)
        {
            return Err(Error::InvalidPayload);
        }
        let limit = Self::message_limit(entry.round, entry.to, parties.len());
        let (payload, _) = crate::message::decode_board_payload(&entry.payload, limit)?;
        let output = DealerPayload::parse(&payload, parties.len())?;
        let mut keys = vec![output.ek.to_vec(), output.crs.to_vec()];
        keys.extend(output.verification_keys(entry.sessionId, parties));
        Ok(keys)
    }

    /// Reads the encrypted client key from the authenticated dealer broadcast ([KG-13]).
    /// The caller verifies the signed board entry and supplies the bytes committed by it.
    pub fn replay_backend_data(
        entry: &DkgMessage,
        bytes: &[u8],
        parties: usize,
    ) -> Result<Vec<u8>, Error> {
        if !Self::is_public_broadcast(entry) || !entry.data.matches(bytes) {
            return Err(Error::InvalidPayload);
        }
        let limit = Self::message_limit(entry.round, entry.to, parties);
        let (payload, _) = crate::message::decode_board_payload(bytes, limit)?;
        Ok(DealerPayload::parse(&payload, parties)?
            .encrypted_key
            .to_vec())
    }
}

impl Backend for InsecureDev {
    fn backend_id(&self) -> &str {
        ID
    }

    fn rounds(&self) -> u16 {
        2
    }

    fn payload_limit(&self, round: u16, recipient: u16, params: &Params) -> usize {
        Self::message_limit(round, recipient, params.parties.len())
    }

    fn recipients(&self, round: u16, party: u16, params: &Params) -> Vec<u16> {
        match round {
            0 => vec![BROADCAST],
            DEALER_ROUND if usize::from(party) == params.parties.len() => {
                (1..=party).chain([BROADCAST]).collect()
            }
            _ => Vec::new(),
        }
    }

    fn advance(&self, state: &State, inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, Error> {
        let params = state.params();
        match state.current_round() {
            Some(0) => {
                TfheParams::from_id(&params.tfhe_params).map_err(|_| Error::InvalidParameters)?;
                let bits = params.crs_max_bits as usize;
                if !(2..=2 * MAX_BALLOT_BLOCKS).contains(&bits) || !bits.is_multiple_of(2) {
                    return Err(Error::InvalidParameters);
                }
                if usize::from(state.party()) == params.parties.len() {
                    Err(Error::Backend)
                } else {
                    Ok(Vec::new())
                }
            }
            Some(DEALER_ROUND) => {
                // Routes put the dealer's private message before its broadcast.
                let [private, public] = inbox else {
                    return Err(Error::UnexpectedMessage);
                };
                let output = DealerPayload::parse(public.payload(), params.parties.len())?;
                output.check_share(params.session_id, state.party(), private.payload())?;
                Ok(Vec::new())
            }
            _ => Err(Error::Backend),
        }
    }

    fn advance_with_snapshot(
        &self,
        state: &State,
        inbox: &[Received<'_>],
        publish: &dyn Fn(&[u8]) -> Result<String, Error>,
    ) -> Result<BackendAdvance, Error> {
        if state.current_round() == Some(0)
            && usize::from(state.party()) == state.params().parties.len()
        {
            let params = state.params();
            let tfhe =
                TfheParams::from_id(&params.tfhe_params).map_err(|_| Error::InvalidParameters)?;
            let bits = params.crs_max_bits as usize;
            if !(2..=2 * MAX_BALLOT_BLOCKS).contains(&bits) || !bits.is_multiple_of(2) {
                return Err(Error::InvalidParameters);
            }
            let outgoing = deal(params, tfhe, bits, publish)?;
            Ok(BackendAdvance {
                outgoing,
                snapshot: Zeroizing::new(state.backend_snapshot().to_vec()),
            })
        } else {
            Ok(BackendAdvance {
                outgoing: self.advance(state, inbox)?,
                snapshot: Zeroizing::new(state.backend_snapshot().to_vec()),
            })
        }
    }

    fn finalize(
        &self,
        state: State,
        passphrase: &[u8],
        fetch: &ArtifactFetcher<'_>,
    ) -> Result<Finalized, Error> {
        dkg_finalize(state, passphrase, fetch)
    }
}

/// Finalizes the authenticated dealer round and seals the local share ([KG-09], [DF-09]).
/// The envelope's plaintext is the 32-byte session ID, the big-endian u16 party index
/// and the 32-byte share, in that order.
pub fn dkg_finalize(
    state: State,
    passphrase: &[u8],
    fetch: &ArtifactFetcher<'_>,
) -> Result<Output, Error> {
    let params = state.params();
    if params.backend_id != ID {
        return Err(Error::Backend);
    }
    if state.current_round().is_some() {
        return Err(Error::Incomplete);
    }
    let approval_commitment = crate::message::bounded_approval(params)?.commitment();
    let (round_zero, last_round) = state
        .received()
        .split_at_checked(params.parties.len())
        .ok_or(Error::MissingMessages)?;
    let [private, public] = last_round else {
        return Err(Error::MissingMessages);
    };
    let backend = InsecureDev;
    if private.payload.len() > backend.payload_limit(DEALER_ROUND, state.party(), params)
        || public.payload.len() > backend.payload_limit(DEALER_ROUND, BROADCAST, params)
    {
        return Err(Error::TooLarge);
    }
    let output = DealerPayload::parse(&public.payload, params.parties.len())?;
    let evk = fetch(&output.evk)?;
    if !output.evk.matches(&evk) || !valid_cid_reference(&output.evk.uri) {
        return Err(Error::PublicOutputMismatch("EvK"));
    }
    let private = state.receive(private)?;
    let party = state.party();
    output.check_share(params.session_id, party, private.payload())?;

    let mut share = Zeroizing::new(Vec::with_capacity(32 + 2 + SHARE_LEN));
    share.extend_from_slice(params.session_id.as_slice());
    share.extend_from_slice(&party.to_be_bytes());
    share.extend_from_slice(private.payload());
    let sealed_dsk = SealedSecret::seal(
        Kind::DecryptionShare,
        KdfParams::default(),
        passphrase,
        &share,
    )?;

    let approvals: Vec<_> = round_zero
        .iter()
        .map(|message| message.signing_hash_with_commitment(approval_commitment))
        .collect();
    let transcript_hash = transcript_hash(params.session_id, approvals, public);
    Ok(Finalized {
        sealed_dsk,
        transcript_hash,
        public: output.public(params, evk),
    })
}

fn deal(
    params: &Params,
    tfhe: TfheParams,
    crs_max_bits: usize,
    publish: &dyn Fn(&[u8]) -> Result<String, Error>,
) -> Result<Vec<Outgoing>, Error> {
    let session = params.session_id;
    let mut key = Zeroizing::new([0; SHARE_LEN]);
    getrandom::fill(key.as_mut()).map_err(|_| Error::Randomness)?;
    let client = ClientKey::generate(tfhe.config());
    let encrypted_key = encrypt_client(&client, &key, session)?;
    let ek = safe_serialize(&CompactPublicKey::new(&client)).map_err(|_| Error::Artifact)?;
    let evk = safe_serialize(&ServerKey::new(&client)).map_err(|_| Error::Artifact)?;
    drop(client);
    // The host uploads the whole EvK before the signed broadcast can name its CID. It
    // remains off chain even when the election uses calldata or contract storage.
    let evk_uri = publish(&evk)?;
    if !valid_cid_reference(&evk_uri) {
        return Err(Error::InvalidPayload);
    }
    let evk_reference = ArtifactRef {
        hash: keccak256(&evk),
        size: evk.len() as u64,
        uri: evk_uri,
    };
    let crs =
        CompactPkeCrs::from_config(tfhe.config(), crs_max_bits).map_err(|_| Error::Artifact)?;
    let crs = safe_serialize(&crs).map_err(|_| Error::Artifact)?;

    let evk_ref = BlobRef {
        hash: evk_reference.hash,
        size: evk_reference.size,
        strategy: 3,
        uri: evk_reference.uri,
    }
    .abi_encode();
    let fields = [&ek, &evk_ref, &crs, &encrypted_key];
    let parties = params.parties.len();
    let mut public = Vec::with_capacity(
        fields.iter().map(|bytes| 4 + bytes.len()).sum::<usize>() + parties * 32,
    );
    for field in fields {
        public.extend_from_slice(&(field.len() as u32).to_be_bytes());
        public.extend_from_slice(field);
    }
    let mut random_coefficients = Zeroizing::new(vec![0; (usize::from(params.t) - 1) * SHARE_LEN]);
    getrandom::fill(&mut random_coefficients).map_err(|_| Error::Randomness)?;
    let mut outgoing = Vec::with_capacity(parties + 1);
    for recipient in 1..=parties as u16 {
        let payload = shamir_share(&key, &random_coefficients, recipient);
        public.extend_from_slice(share_commitment(session, recipient, &payload).as_slice());
        outgoing.push(Outgoing::Private { recipient, payload });
    }
    outgoing.push(Outgoing::Broadcast(public));
    Ok(outgoing)
}

fn valid_cid_reference(uri: &str) -> bool {
    let Some(text) = uri.strip_prefix("ipfs://") else {
        return false;
    };
    valid_ipfs_authority(text)
}

fn encrypt_client(
    client: &ClientKey,
    key: &[u8; SHARE_LEN],
    session: B256,
) -> Result<Vec<u8>, Error> {
    // The only TFHE secret bytes leaving this function are authenticated ciphertext ([DF-01]).
    let secret = Zeroizing::new(safe_serialize(client).map_err(|_| Error::Artifact)?);
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;
    let aad = client_key_aad(session);
    let ciphertext = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &secret,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Encryption)?;
    let mut bytes = Vec::with_capacity(nonce.len() + ciphertext.len());
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    Ok(bytes)
}

fn client_key_aad(session: B256) -> Vec<u8> {
    ("rayshomar/insecure-dev/client-key/v1", session).abi_encode_params()
}

fn shamir_share(key: &[u8; SHARE_LEN], coefficients: &[u8], x: u16) -> Zeroizing<Vec<u8>> {
    let mut share = Zeroizing::new(vec![0; SHARE_LEN]);
    let (words, _) = share.as_chunks_mut::<2>();
    let (coefficients, _) = coefficients.as_chunks::<SHARE_LEN>();
    for (i, output) in words.iter_mut().enumerate() {
        let offset = i * 2;
        let mut value = 0;
        // Horner's rule, starting at the highest degree. Each degree has 16 independent words.
        for coefficient in coefficients.iter().rev() {
            value = field_mul(value, x)
                ^ u16::from_be_bytes([coefficient[offset], coefficient[offset + 1]]);
        }
        value = field_mul(value, x) ^ u16::from_be_bytes([key[offset], key[offset + 1]]);
        output.copy_from_slice(&value.to_be_bytes());
    }
    share
}

// GF(2^16) with polynomial x^16 + x^12 + x^3 + x + 1. The public party index is the
// nonzero point of evaluation, including indices larger than 255.
fn field_mul(mut a: u16, mut b: u16) -> u16 {
    let mut product = 0;
    for _ in 0..16 {
        product ^= a & 0u16.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x100b & 0u16.wrapping_sub(a >> 15));
        b >>= 1;
    }
    product
}

type ShareCommitment = (
    sol_data::String,
    sol_data::FixedBytes<32>,
    sol_data::Uint<16>,
    sol_data::FixedBytes<32>,
);

fn share_commitment(session: B256, party: u16, share: &[u8]) -> B256 {
    keccak256(Zeroizing::new(ShareCommitment::abi_encode_params(&(
        "rayshomar/insecure-dev/share/v1",
        session,
        party,
        B256::from_slice(share),
    ))))
}

fn transcript_hash(session: B256, approvals: Vec<B256>, public: &Message) -> B256 {
    keccak256(
        (
            "rayshomar/insecure-dev/transcript/v1",
            session,
            approvals,
            keccak256(&public.payload),
        )
            .abi_encode_params(),
    )
}

struct DealerPayload<'a> {
    ek: &'a [u8],
    evk: ArtifactRef,
    crs: &'a [u8],
    encrypted_key: &'a [u8],
    commitments: &'a [u8],
}

impl<'a> DealerPayload<'a> {
    fn parse(mut bytes: &'a [u8], parties: usize) -> Result<Self, Error> {
        let ek = take_field(&mut bytes, ObjectKind::Ek.size_limit())?;
        let evk_ref = take_field(&mut bytes, 2_048)?;
        let evk_blob = <BlobRef as SolValue>::abi_decode_validate(evk_ref)
            .map_err(|_| Error::InvalidPayload)?;
        if evk_blob.strategy != 3
            || evk_blob.size == 0
            || evk_blob.size > ObjectKind::Evk.size_limit()
            || !valid_cid_reference(&evk_blob.uri)
        {
            return Err(Error::InvalidPayload);
        }
        let evk = ArtifactRef {
            hash: evk_blob.hash,
            size: evk_blob.size,
            uri: evk_blob.uri,
        };
        let crs = take_field(&mut bytes, ObjectKind::Crs.size_limit())?;
        let encrypted_key = take_field(
            &mut bytes,
            ObjectKind::ClientKey.size_limit() + (NONCE_LEN + TAG_LEN) as u64,
        )?;
        if encrypted_key.len() <= NONCE_LEN + TAG_LEN || bytes.len() != parties * 32 {
            return Err(Error::InvalidPayload);
        }
        Ok(Self {
            ek,
            evk,
            crs,
            encrypted_key,
            commitments: bytes,
        })
    }

    fn public(&self, params: &Params, evk: std::sync::Arc<[u8]>) -> PublicOutputs {
        PublicOutputs {
            ek: self.ek.into(),
            evk,
            crs: self.crs.into(),
            verification_keys: self.verification_keys(params.session_id, &params.parties),
            backend_data: self.encrypted_key.to_vec(),
        }
    }

    fn check_share(&self, session: B256, party: u16, share: &[u8]) -> Result<(), Error> {
        let index = usize::from(party.checked_sub(1).ok_or(Error::InvalidParameters)?);
        let commitment = self
            .commitments
            .get(index * 32..(index + 1) * 32)
            .ok_or(Error::InvalidParameters)?;
        if share.len() != SHARE_LEN
            || share_commitment(session, party, share).as_slice() != commitment
        {
            return Err(Error::InvalidPayload);
        }
        Ok(())
    }

    fn verification_keys(&self, session: B256, parties: &[Party]) -> Vec<Vec<u8>> {
        let (commitments, _) = self.commitments.as_chunks::<32>();
        parties
            .iter()
            .enumerate()
            .zip(commitments)
            .map(|((index, party), commitment)| {
                VerificationKey::abi_encode_params(&(
                    session,
                    (index + 1) as u16,
                    party.kind,
                    &party.credential,
                    B256::from_slice(commitment),
                ))
            })
            .collect()
    }
}

fn take_field<'a>(bytes: &mut &'a [u8], limit: u64) -> Result<&'a [u8], Error> {
    let (length, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or(Error::InvalidPayload)?;
    let length = u32::from_be_bytes(*length);
    if length == 0 || u64::from(length) > limit {
        return Err(Error::InvalidPayload);
    }
    let (field, rest) = rest
        .split_at_checked(length as usize)
        .ok_or(Error::InvalidPayload)?;
    *bytes = rest;
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-0066 Shamir shares use the whole one-based party index as the evaluation point.
    #[test]
    fn evaluates_each_word_over_the_documented_field() {
        // One word has f(x) = 0xabcd + 0x8000*x and the next has g(x) = 0x0123 + x².
        let mut key = [0; SHARE_LEN];
        key[..4].copy_from_slice(&[0xab, 0xcd, 0x01, 0x23]);
        let mut coefficients = [0; 2 * SHARE_LEN];
        coefficients[0] = 0x80;
        coefficients[SHARE_LEN + 3] = 1;
        let one = shamir_share(&key, &coefficients, 1);
        let two = shamir_share(&key, &coefficients, 2);
        assert_eq!(&one[..4], &[0x2b, 0xcd, 0x01, 0x22]);
        assert_eq!(&two[..4], &[0xbb, 0xc6, 0x01, 0x27]);
        assert_eq!(&shamir_share(&key, &coefficients, 256)[2..4], &[0x11, 0x28]);
    }
}
