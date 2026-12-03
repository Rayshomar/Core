//! The `dkg` WASM module (client-side crypto). Design: `wasm/Design.md`.

use protocol::encoding::{B256, Party, VerifierPolicy};
use serde::{Deserialize, Serialize};

pub mod hpke;

/// Backend metadata for round validation.
pub trait Backend {
    /// Backend identifier recorded with the session.
    fn backend_id(&self) -> &str;
    /// Number of rounds, including round 0.
    fn rounds(&self) -> u16;
    /// Number of messages the party sends in the round.
    fn messages_per_party(&self, round: u16, party: u16) -> usize;
}

/// Parameters approved in round 0 ([KG-08], [SM-20], [SM-27]).
#[derive(Clone)]
pub struct Params {
    /// Attempt-specific session identifier.
    pub session_id: B256,
    /// Identifier of the key backend.
    pub backend_id: String,
    /// Pinned TFHE parameter-set identifier.
    pub tfhe_params: String,
    /// Key holders in party-index order, with the dealer last for development.
    pub parties: Vec<Party>,
    /// Decryption threshold.
    pub t: u8,
    /// Plaintext capacity needed for the largest proven list.
    pub crs_max_bits: u32,
    /// Canonical hash of the election configuration.
    pub config_hash: B256,
    /// Verifier set, quorum and minimum counted ballots.
    pub verifier_policy: VerifierPolicy,
}

/// Signed round message ([KG-08], [KG-09]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Session identifier.
    pub session_id: B256,
    /// Round number, starting at zero.
    pub round: u16,
    /// Sender's party index.
    pub from: u16,
    /// Recipient's party index or `protocol::board::BROADCAST`.
    pub to: u16,
    /// Round payload.
    pub payload: Vec<u8>,
    /// Signature by the sender.
    pub signature: Vec<u8>,
}

impl Message {
    /// Extracts the ephemeral encryption key carried by a round-0 approval ([KG-09]).
    pub fn round_zero_key(&self) -> Result<[u8; 32], Error> {
        todo!("pending #39")
    }

    /// The digest the sender signs, covering the session approval in round 0 ([KG-08]).
    pub fn signing_hash(&self, _params: &Params) -> B256 {
        todo!("pending #39")
    }
}

/// Local ceremony state for persistence by the host.
#[derive(Serialize, Deserialize)]
pub struct State {
    _pending: (),
}

/// Pending DKG error interface.
#[derive(Debug)]
pub struct Error;

/// Round advancement.
#[derive(Debug)]
pub enum Round {
    /// Messages to publish before advancing.
    Continue(Vec<Message>),
    /// Local outputs are ready to finalize.
    Done,
}

/// Evidence attributable to a party.
pub struct Blame {
    /// Party that signed the offending message.
    pub party: u16,
    /// Offending signed message.
    pub message: Message,
}

/// Starts a session with a signed ephemeral public key ([KG-08], [KG-09]).
pub fn dkg_init(
    _params: &Params,
    _backend: &dyn Backend,
    _party: u16,
    _sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<(State, Message), Error> {
    todo!("pending #39")
}

/// Checks a round-0 approval against the expected session ([KG-08], [KG-09]).
pub fn verify_round_zero(_params: &Params, _message: &Message) -> Result<(), Error> {
    todo!("pending #39")
}

/// Consumes the current round's messages and advances the local state ([KG-09], [KG-19]).
pub fn dkg_round(
    _state: &mut State,
    _backend: &dyn Backend,
    _messages: &[Message],
    _sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<Round, Error> {
    todo!("pending #39")
}

/// Returns the state's attributable evidence.
pub fn dkg_blame(_state: &State) -> &[Blame] {
    todo!("pending #39")
}

#[cfg(all(feature = "insecure-dev", not(target_arch = "wasm32")))]
pub mod insecure_dev;
