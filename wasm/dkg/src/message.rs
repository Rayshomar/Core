use std::collections::BTreeMap;

use alloy_sol_types::{SolType, sol_data};
use protocol::board::{BROADCAST, DkgMessage, verify_party_digest};
use protocol::encoding::{B256, DkgApproval, dkg_message_hash};
use serde::{Deserialize, Serialize};

use crate::{Backend, Error, MAX_DKG_APPROVAL_BYTES, MAX_DKG_SIGNATURE_BYTES, Params, hpke};

type BoardPayload = (sol_data::Bytes, sol_data::Bytes);

/// Maximum encoded board payload for the round's inner message and credential signature.
pub const fn board_payload_limit(message_limit: usize) -> usize {
    message_limit.saturating_add(MAX_DKG_SIGNATURE_BYTES + 192)
}

/// Validates the lengths of the inline ABI fields before admitting the board message ([DF-05]).
pub fn check_board_payload(bytes: &[u8], message_limit: usize) -> Result<(), Error> {
    decode_board_payload(bytes, message_limit).map(|_| ())
}

pub(crate) fn decode_board_payload(
    bytes: &[u8],
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if bytes.len() > board_payload_limit(limit) {
        return Err(Error::TooLarge);
    }
    let (payload, signature) =
        BoardPayload::abi_decode_params_validate(bytes).map_err(|_| Error::InvalidPayload)?;
    if payload.len() > limit || signature.len() > MAX_DKG_SIGNATURE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok((payload.into(), signature.into()))
}

fn approval_fields(params: &Params) -> DkgApproval<'_> {
    DkgApproval {
        backend_id: &params.backend_id,
        tfhe_params: &params.tfhe_params,
        parties: &params.parties,
        t: params.t,
        crs_max_bits: params.crs_max_bits,
        config_hash: params.config_hash,
        verifier_policy: &params.verifier_policy,
    }
}

pub(crate) fn bounded_approval(params: &Params) -> Result<DkgApproval<'_>, Error> {
    let approval = approval_fields(params);
    if approval.encoded_size() > MAX_DKG_APPROVAL_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(approval)
}

/// Signed round message ([KG-08], [KG-09]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// Session identifier.
    pub session_id: B256,
    /// Round number, starting at zero.
    pub round: u16,
    /// Sender's one-based party index.
    pub from: u16,
    /// Recipient's one-based party index or [`BROADCAST`].
    pub to: u16,
    /// Round payload. Private payloads are HPKE ciphertexts.
    pub payload: Vec<u8>,
    /// Ceremony signature by the sender.
    pub signature: Vec<u8>,
}

impl Message {
    /// Validates and extracts the ephemeral X25519 public key in a round-0 broadcast
    /// ([KG-09], [DF-08]).
    /// Verify the approval before using its key.
    pub fn round_zero_key(&self) -> Result<[u8; 32], Error> {
        if self.round != 0 || self.to != BROADCAST {
            return Err(Error::UnexpectedMessage);
        }
        self.payload
            .as_slice()
            .try_into()
            .ok()
            .filter(hpke::valid_public_key)
            .ok_or(Error::InvalidPayload)
    }

    /// Digest the sender signs, including each session approval field in round 0
    /// ([KG-08], [KG-09], [SM-20], [SM-27]).
    /// Pass previously validated parameters. Use the ceremony functions to check input bounds.
    pub fn signing_hash(&self, params: &Params) -> B256 {
        let commitment = if self.round == 0 {
            approval_fields(params).commitment()
        } else {
            B256::ZERO
        };
        self.signing_hash_with_commitment(commitment)
    }

    pub(crate) fn signing_hash_with_commitment(&self, commitment: B256) -> B256 {
        dkg_message_hash(
            self.session_id,
            self.round,
            self.from,
            self.to,
            &self.payload,
            commitment,
        )
    }

    /// Bytes carried inline or by reference in the board's [`DkgMessage`].
    pub fn board_payload(&self) -> Vec<u8> {
        BoardPayload::abi_encode_params(&(&self.payload, &self.signature))
    }

    /// Reconstructs a message from a board entry and its BlobRef-checked bytes.
    /// Use [`crate::dkg_round`] or [`crate::verify_round_zero`] to authenticate the result.
    pub fn from_board(
        params: &Params,
        backend: &dyn Backend,
        entry: &DkgMessage,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let from = params
            .parties
            .iter()
            .position(|party| party.leaf == entry.leaf)
            .and_then(|index| u16::try_from(index + 1).ok())
            .ok_or(Error::UnexpectedMessage)?;
        Self::decode_board(backend, params, entry, bytes, from)
    }

    fn decode_board(
        backend: &dyn Backend,
        params: &Params,
        entry: &DkgMessage,
        bytes: &[u8],
        from: u16,
    ) -> Result<Self, Error> {
        let limit = backend.payload_limit(entry.round, entry.to, params);
        if bytes.len() > board_payload_limit(limit) {
            return Err(Error::TooLarge);
        }
        if !entry.data.matches(bytes) {
            return Err(Error::InvalidPayload);
        }
        let (payload, signature) = decode_board_payload(bytes, limit)?;
        Ok(Self {
            session_id: entry.sessionId,
            round: entry.round,
            from,
            to: entry.to,
            payload,
            signature,
        })
    }

    pub(crate) fn verify_signature(
        &self,
        params: &Params,
        digest: impl FnOnce() -> B256,
    ) -> Result<(), Error> {
        if self.signature.len() > MAX_DKG_SIGNATURE_BYTES {
            return Err(Error::TooLarge);
        }
        let party = params.party(self.from).ok_or(Error::UnexpectedMessage)?;
        if !verify_party_digest(party, digest(), &self.signature) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}

/// Verifies a round's board payloads with one party index and one bounded approval commitment
/// ([KG-08], [KG-10], [DF-05]).
pub struct BoardMessages<'a> {
    params: &'a Params,
    parties: BTreeMap<B256, u16>,
    round: u16,
    commitment: B256,
}

impl<'a> BoardMessages<'a> {
    /// Prepares the signed configuration for checking messages of `round`.
    pub fn new(params: &'a Params, round: u16) -> Result<Self, Error> {
        let commitment = if round == 0 {
            bounded_approval(params)?.commitment()
        } else {
            B256::ZERO
        };
        let mut parties = BTreeMap::new();
        for (index, party) in params.parties.iter().enumerate() {
            let index = u16::try_from(index + 1).map_err(|_| Error::InvalidParameters)?;
            if parties.insert(party.leaf, index).is_some() {
                return Err(Error::InvalidParameters);
            }
        }
        Ok(Self {
            params,
            parties,
            round,
            commitment,
        })
    }

    /// Checks the board commitment, slot and ceremony signature before returning the message.
    pub fn verify(
        &self,
        backend: &dyn Backend,
        entry: &DkgMessage,
        bytes: &[u8],
    ) -> Result<Message, Error> {
        if entry.round != self.round || entry.sessionId != self.params.session_id {
            return Err(Error::UnexpectedMessage);
        }
        let from = *self
            .parties
            .get(&entry.leaf)
            .ok_or(Error::UnexpectedMessage)?;
        let message = Message::decode_board(backend, self.params, entry, bytes, from)?;
        if self.round == 0 {
            message.round_zero_key()?;
        }
        message.verify_signature(self.params, || {
            message.signing_hash_with_commitment(self.commitment)
        })?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [KG-09] [DF-08] Refuse a nonzero X25519 key that cannot establish an HPKE secret.
    #[test]
    fn round_zero_rejects_nonzero_low_order_key() {
        let mut payload = vec![0; 32];
        payload[0] = 1;
        let message = Message {
            session_id: B256::ZERO,
            round: 0,
            from: 1,
            to: BROADCAST,
            payload,
            signature: Vec::new(),
        };
        assert!(matches!(
            message.round_zero_key(),
            Err(Error::InvalidPayload)
        ));
    }
}
