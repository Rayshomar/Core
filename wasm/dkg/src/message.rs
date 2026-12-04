use alloy_sol_types::{SolType, sol_data};
use protocol::board::{BROADCAST, DkgMessage, verify_party_digest};
use protocol::encoding::{B256, DkgApproval, dkg_message_hash};
use serde::{Deserialize, Serialize};

use crate::{Backend, Error, MAX_DKG_SIGNATURE_BYTES, Params};

type BoardPayload = (sol_data::Bytes, sol_data::Bytes);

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
    /// Extracts the ephemeral X25519 public key in a round-0 broadcast ([KG-09]).
    /// Verify the approval before using its key.
    pub fn round_zero_key(&self) -> Result<[u8; 32], Error> {
        if self.round != 0 || self.to != BROADCAST {
            return Err(Error::UnexpectedMessage);
        }
        self.payload
            .as_slice()
            .try_into()
            .ok()
            .filter(|key| *key != [0; 32])
            .ok_or(Error::InvalidPayload)
    }

    /// Digest the sender signs, including each session approval field in round 0
    /// ([KG-08], [KG-09], [SM-20], [SM-27]).
    pub fn signing_hash(&self, params: &Params) -> B256 {
        let approval = if self.round == 0 {
            DkgApproval {
                backend_id: &params.backend_id,
                tfhe_params: &params.tfhe_params,
                parties: &params.parties,
                t: params.t,
                crs_max_bits: params.crs_max_bits,
                config_hash: params.config_hash,
                verifier_policy: &params.verifier_policy,
            }
            .encode()
        } else {
            Vec::new()
        };
        dkg_message_hash(
            self.session_id,
            self.round,
            self.from,
            self.to,
            &self.payload,
            &approval,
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
        let payload_limit = backend.payload_limit(entry.round, entry.to, params);
        if bytes.len() > payload_limit.saturating_add(MAX_DKG_SIGNATURE_BYTES + 192) {
            return Err(Error::TooLarge);
        }
        let from = params
            .parties
            .iter()
            .position(|party| party.leaf == entry.leaf)
            .and_then(|index| u16::try_from(index + 1).ok())
            .ok_or(Error::UnexpectedMessage)?;
        if !entry.data.matches(bytes) {
            return Err(Error::InvalidPayload);
        }
        let (payload, signature) =
            BoardPayload::abi_decode_params_validate(bytes).map_err(|_| Error::InvalidPayload)?;
        if payload.len() > payload_limit {
            return Err(Error::TooLarge);
        }
        if signature.len() > MAX_DKG_SIGNATURE_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            session_id: entry.sessionId,
            round: entry.round,
            from,
            to: entry.to,
            payload: payload.into(),
            signature: signature.into(),
        })
    }

    pub(crate) fn verify_signature(&self, params: &Params) -> Result<(), Error> {
        if self.signature.len() > MAX_DKG_SIGNATURE_BYTES {
            return Err(Error::TooLarge);
        }
        let party = params.party(self.from).ok_or(Error::UnexpectedMessage)?;
        if !verify_party_digest(party, self.signing_hash(params), &self.signature) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}
