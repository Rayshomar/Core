//! Offline DKG rounds and authenticated point-to-point transport. Design: `wasm/Design.md`.

use std::sync::Arc;

use alloy_sol_types::SolValue;
use protocol::board::BROADCAST;
use protocol::encoding::{B256, ElectionConfig, Party, VerifierPolicy, config_hash};
use protocol::sealed_secret::SealedSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod hpke;
mod message;
mod round;

pub use message::{BoardMessages, Message, board_payload_limit, check_board_payload};
pub use round::{
    Blame, State, dkg_blame, dkg_init, dkg_round, dkg_round_with_publisher, round_recipients,
    verify_round_zero,
};

/// Backend ID recorded on development dealer boards.
pub const INSECURE_DEV_BACKEND_ID: &str = "insecure-dev/v1";
/// The round in which Core sends the development dealer's only post-approval messages.
pub const INSECURE_DEV_DEALER_ROUND: u16 = 1;

/// A round-zero approval contains exactly one X25519 public key ([KG-09]).
pub const MAX_ROUND_ZERO_PAYLOAD_BYTES: usize = 32;
/// Maximum canonical ABI size of the round-zero approval fields ([KG-08], [SM-20], [SM-27]).
pub const MAX_DKG_APPROVAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum encoded DKG credential signature, including WebAuthn authenticator and client data.
/// The development backend applies this limit to partial proofs from the same credentials.
pub const MAX_DKG_SIGNATURE_BYTES: usize = 64 * 1024;
/// Maximum ABI board wrapper for a round-zero key and its signature ([DF-05]).
pub const MAX_ROUND_ZERO_BOARD_BYTES: usize = board_payload_limit(MAX_ROUND_ZERO_PAYLOAD_BYTES);
/// Conservative upper bound for backend messages other than round zero ([DF-05]).
pub const MAX_BACKEND_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Backend-neutral public artifacts from a completed ceremony ([KG-13]).
pub struct PublicOutputs {
    /// Encryption key bytes.
    pub ek: Arc<[u8]>,
    /// Evaluation key bytes, fetched from the signed off-chain reference.
    pub evk: Arc<[u8]>,
    /// Public proof parameters.
    pub crs: Arc<[u8]>,
    /// Per-party verification data in party-list order.
    pub verification_keys: Vec<Vec<u8>>,
    /// Backend-owned public data needed for verification and combination.
    pub backend_data: Vec<u8>,
}

/// Backend-neutral result of finalizing a local DKG state ([KG-13], [KG-14]).
pub struct Finalized {
    /// This party's sealed storage share.
    pub sealed_dsk: SealedSecret,
    /// Public artifacts agreed by all parties.
    pub public: PublicOutputs,
    /// Hash of the completed public transcript.
    pub transcript_hash: B256,
}

/// Checks published EK, EvK and CRS hashes before their use ([KG-13]).
pub fn check_public_outputs(outputs: &PublicOutputs, hashes: [B256; 3]) -> Result<(), Error> {
    for ((bytes, name), expected) in [
        (&outputs.ek, "EK"),
        (&outputs.evk, "EvK"),
        (&outputs.crs, "CRS"),
    ]
    .into_iter()
    .zip(hashes)
    {
        if alloy_primitives::keccak256(bytes) != expected {
            return Err(Error::PublicOutputMismatch(name));
        }
    }
    Ok(())
}

/// One backend transition, including opaque private restart state.
pub struct BackendAdvance {
    /// Payloads for the next round.
    pub outgoing: Vec<Outgoing>,
    /// Backend-owned state held only in the host's encrypted local snapshot.
    pub snapshot: Zeroizing<Vec<u8>>,
}

/// A content-addressed public object referenced by a signed DKG message ([DF-05], [KG-13]).
#[derive(Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    /// Keccak-256 of the bytes.
    pub hash: B256,
    /// Exact byte length.
    pub size: u64,
    /// Bare `ipfs://CID` location.
    pub uri: String,
}

/// Host callback that fetches a public artifact by its signed reference.
pub type ArtifactFetcher<'a> = dyn Fn(&ArtifactRef) -> Result<Arc<[u8]>, Error> + 'a;

impl ArtifactRef {
    /// Checks fetched bytes before use ([DF-05]).
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && alloy_primitives::keccak256(bytes) == self.hash
    }
}

/// Backend metadata, routing and round processing.
pub trait Backend {
    /// Backend identifier recorded with the session.
    fn backend_id(&self) -> &str;
    /// Number of rounds, including round 0.
    fn rounds(&self) -> u16;
    /// Maximum payload bytes accepted before signature hashing, copying or HPKE ([KG-09]).
    fn payload_limit(&self, round: u16, _recipient: u16, _params: &Params) -> usize {
        if round == 0 {
            MAX_ROUND_ZERO_PAYLOAD_BYTES
        } else {
            MAX_BACKEND_PAYLOAD_BYTES
        }
    }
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

    /// Advances a round while preserving backend-private resumable state ([KG-09]).
    fn advance_with_snapshot(
        &self,
        state: &State,
        inbox: &[Received<'_>],
        _publish: &dyn Fn(&[u8]) -> Result<String, Error>,
    ) -> Result<BackendAdvance, Error> {
        Ok(BackendAdvance {
            outgoing: self.advance(state, inbox)?,
            snapshot: Zeroizing::new(state.backend_snapshot().to_vec()),
        })
    }

    /// Finalizes any backend through the same sealed-share and public-output boundary
    /// ([KG-13], [KG-14]). Backends may use their private snapshot and authenticated transcript.
    fn finalize(
        &self,
        _state: State,
        _passphrase: &[u8],
        _fetch: &ArtifactFetcher<'_>,
    ) -> Result<Finalized, Error> {
        Err(Error::Backend)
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
    /// An approval, board wrapper or round message exceeds its input bound.
    #[error("DKG input exceeds its size limit")]
    TooLarge,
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
