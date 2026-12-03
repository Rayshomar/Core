//! Offline DKG rounds and authenticated point-to-point transport. Design: `wasm/Design.md`.

use alloy_sol_types::SolValue;
use protocol::board::BROADCAST;
use protocol::encoding::{B256, ElectionConfig, Party, VerifierPolicy, config_hash};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod hpke;
mod message;
mod round;

pub use message::Message;
pub use round::{Blame, State, dkg_blame, dkg_init, dkg_round, verify_round_zero};

/// Backend metadata, routing and round processing.
pub trait Backend {
    /// Backend identifier recorded with the session.
    fn backend_id(&self) -> &str;
    /// Number of rounds, including round 0.
    fn rounds(&self) -> u16;
    /// Number of broadcasts in the default schedule, either zero or one.
    /// For a backend with explicit routing, use the length of [`Self::recipients`].
    fn messages_per_party(&self, round: u16, _party: u16) -> usize {
        usize::from(round == 0)
    }

    /// Expected destinations for a sender in a round. Each destination occurs once, so the
    /// list also supplies the message count for that sender under these parameters.
    ///
    /// The default schedule has one broadcast in round 0. Backends with private messages
    /// or multiple destinations specify their routes here.
    fn recipients(&self, round: u16, party: u16, _params: &Params) -> Vec<u16> {
        if self.messages_per_party(round, party) == 1 {
            vec![BROADCAST]
        } else {
            Vec::new()
        }
    }

    /// Processes the authenticated inbox in sender and recipient order and produces the
    /// next round's payloads. The last round returns an empty list.
    ///
    /// An approval-only backend can use the default empty output.
    fn advance(&self, _state: &State, _inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, Error> {
        Ok(Vec::new())
    }
}

/// A message ready for backend processing. Private plaintext is available only to the recipient.
pub struct Received<'a> {
    message: &'a Message,
    plaintext: Option<Zeroizing<Vec<u8>>>,
}

impl Received<'_> {
    /// The authenticated message as published to the board.
    pub fn message(&self) -> &Message {
        self.message
    }

    /// The public payload or authenticated private plaintext.
    pub fn payload(&self) -> &[u8] {
        self.plaintext
            .as_ref()
            .map_or(self.message.payload.as_slice(), |plaintext| {
                plaintext.as_slice()
            })
    }
}

/// A backend payload for the next round.
pub enum Outgoing {
    /// Public payload sent to all parties.
    Broadcast(Vec<u8>),
    /// Private payload to encrypt for one party ([KG-09], [KG-19]).
    Private {
        /// The recipient's one-based party index.
        recipient: u16,
        /// Secret payload, cleared when dropped.
        payload: Zeroizing<Vec<u8>>,
    },
}

impl Outgoing {
    fn recipient(&self) -> u16 {
        match self {
            Self::Broadcast(_) => BROADCAST,
            Self::Private { recipient, .. } => *recipient,
        }
    }
}

/// Parameters approved in round 0 ([KG-08], [SM-20], [SM-27]).
#[derive(Clone, Serialize, Deserialize)]
pub struct Params {
    /// Attempt-specific session identifier.
    pub session_id: B256,
    /// Identifier of the key backend.
    pub backend_id: String,
    /// Pinned TFHE parameter-set identifier.
    pub tfhe_params: String,
    /// Key holders in party-index order, with Core-API last.
    #[serde(with = "serde_abi")]
    pub parties: Vec<Party>,
    /// Decryption threshold.
    pub t: u8,
    /// Plaintext capacity needed for the largest proven list.
    pub crs_max_bits: u32,
    /// Canonical hash of the election configuration.
    pub config_hash: B256,
    /// Verifier set, quorum and minimum counted ballots.
    #[serde(with = "serde_abi")]
    pub verifier_policy: VerifierPolicy,
}

impl Params {
    /// Constructs the approved parameters from one decoded board configuration
    /// and its ordered party list ([KG-08], [SM-20], [SM-27]).
    pub fn from_config(
        session_id: B256,
        config: &ElectionConfig,
        parties: Vec<Party>,
        t: u8,
        crs_max_bits: u32,
    ) -> Self {
        Self {
            session_id,
            backend_id: config.backendId.clone(),
            tfhe_params: config.tfheParams.clone(),
            config_hash: config_hash(config, &parties, t),
            parties,
            t,
            crs_max_bits,
            verifier_policy: config.verifierPolicy.clone(),
        }
    }

    fn party(&self, index: u16) -> Option<&Party> {
        if index == BROADCAST {
            return None;
        }
        self.parties.get(usize::from(index.checked_sub(1)?))
    }
}

// Use the existing ABI definitions for the Solidity types in the host's local snapshot.
mod serde_abi {
    use super::*;
    use alloy_sol_types::SolType;

    pub fn serialize<T: SolValue, S: serde::Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&value.abi_encode())
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
    where
        T: SolValue + From<<T::SolType as SolType>::RustType>,
        D: serde::Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        T::abi_decode_validate(&bytes)
            .map_err(|_| serde::de::Error::custom("invalid saved DKG parameters"))
    }
}

/// DKG failures without secret data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid threshold or local party.
    #[error("invalid DKG parameters")]
    InvalidParameters,
    /// The backend or its routing and message counts disagree with the session.
    #[error("inconsistent DKG backend or round plan")]
    Backend,
    /// Message has the wrong session, round, sender or recipient.
    #[error("unexpected DKG message")]
    UnexpectedMessage,
    /// The sender's credential did not authenticate the message.
    #[error("invalid DKG signature")]
    InvalidSignature,
    /// The payload could not be decoded or did not match its reference.
    #[error("invalid DKG payload")]
    InvalidPayload,
    /// The current round's expected inbox is incomplete.
    #[error("missing DKG messages")]
    MissingMessages,
    /// The same message slot was supplied twice.
    #[error("duplicate DKG message")]
    DuplicateMessage,
    /// A sender signed conflicting payloads for the same slot.
    #[error("conflicting signed DKG messages")]
    ConflictingMessages,
    /// The local session has already processed its last round.
    #[error("DKG rounds already complete")]
    RoundComplete,
    /// The system could not provide randomness.
    #[error("DKG randomness unavailable")]
    Randomness,
    /// HPKE rejected a key or payload.
    #[error("DKG HPKE operation failed")]
    Hpke,
    /// The ceremony still needs to process another round.
    #[error("DKG rounds are incomplete")]
    Incomplete,
    /// Generation or versioned serialization of a TFHE artifact failed ([DF-01], [DF-02]).
    #[error("could not generate a TFHE artifact")]
    Artifact,
    /// The published artifact digest differs from the locally finalized output ([KG-13]).
    #[error("published {0} hash differs from the DKG output")]
    PublicOutputMismatch(&'static str),
    /// Encrypting private dealer material failed.
    #[error("could not encrypt dealer material")]
    Encryption,
    /// Sealing the local share failed ([DF-09]).
    #[error("could not seal the local DKG share")]
    Seal(#[from] protocol::sealed_secret::Error),
}

/// Round advancement.
#[derive(Debug)]
pub enum Round {
    /// Messages to publish before advancing.
    Continue(Vec<Message>),
    /// The backend has processed the last inbox.
    Done,
}

#[cfg(all(feature = "insecure-dev", not(target_arch = "wasm32")))]
pub mod insecure_dev;
