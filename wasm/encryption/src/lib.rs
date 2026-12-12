//! The `encryption` WASM module (client-side crypto). Design: `wasm/Design.md`.

use alloy_primitives::{B256, Bytes};
use protocol::ballot::Params;
use protocol::board::{Ballot, BallotSubmission};
use protocol::fhe::ElectionContext;
use protocol::ids::AttemptId;

/// A safe-serialized client ballot and its commitment.
pub struct EncryptedBallot {
    /// Proven compact ciphertext list.
    pub ct: Bytes,
    /// Keccak-256 of the ciphertext bytes.
    pub payload_hash: B256,
}

/// Checks the frozen election inputs [BS-01] [BT-02] [DF-23].
pub fn check_context(
    _context: &ElectionContext,
    _params: &Params,
    _ek: &[u8],
    _crs: &[u8],
) -> Result<(), protocol::ballot::Error> {
    todo!("pending #41")
}

/// Validates the client's plaintext choices [BT-04].
pub fn validate_choices(
    _params: &Params,
    _weight: u64,
    _choices: &[u16],
) -> Result<(), protocol::ballot::Error> {
    todo!("pending #41")
}

/// Encrypts choices and proves the ballot for the supplied election and leaf [BS-01] [BS-25]
/// [BT-04] [SM-03].
pub fn encrypt_ballot(
    _context: &ElectionContext,
    _params: &Params,
    _ek: &[u8],
    _crs: &[u8],
    _leaf: B256,
    _weight: u64,
    _choices: &[u16],
) -> Result<EncryptedBallot, protocol::ballot::Error> {
    todo!("pending #41")
}

/// Builds a no-chain submission using the client-provided signer [DF-20].
pub fn no_chain_submission(
    _attempt: AttemptId,
    _unsigned: BallotSubmission,
    _sign: impl FnOnce(B256) -> Bytes,
) -> BallotSubmission {
    todo!("pending #41")
}

/// Result of checking the saved commitment for the requested leaf.
#[derive(Debug, PartialEq, Eq)]
pub enum Inclusion {
    /// A record for the leaf has the saved hash.
    Included,
    /// The leaf has records with different hashes.
    Mismatch,
    /// There is no record for the leaf.
    Missing,
}

/// Checks the board records for the client's saved hash (ballot submission §5).
pub fn check_inclusion(_leaf: B256, _payload_hash: B256, _records: &[Ballot]) -> Inclusion {
    todo!("pending #41")
}
