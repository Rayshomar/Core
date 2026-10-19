//! Domain-tagged hashes, the shared configuration types and blob references
//! (`docs/protocols/data-formats.md` §3–5, ADR-0069, ADR-0065).
//!
//! Every function here is the ABI encoding layer: it takes the fields with their Solidity types.
//! Stubs until #20 implements them; the conformance tests in `protocol/tests/encoding_vectors.rs`
//! pin their output to the Foundry vectors in `test-vectors/encodings.json`.

pub use alloy_primitives::{Address, B256, FixedBytes, U256};

#[allow(missing_docs)] // the documentation is the NatSpec of the Solidity file
mod sol_types {
    alloy_sol_types::sol!("../contracts/src/interfaces/ElectionConfig.sol");
}
pub use sol_types::{BlobRef, Deadlines, ElectionConfig, Party, VerifierPolicy, WasmDigest};

/// `reg_msg = keccak256(abi.encode("rayshomar/register/v1", bytes32 core_instance_id,
/// bytes16 election_id, uint32 attempt_no, string external_id, uint8 kind, bytes credential))`
/// ([DF-17], data formats §3).
pub fn reg_msg(
    _core_instance_id: B256,
    _election_id: FixedBytes<16>,
    _attempt_no: u32,
    _external_id: &str,
    _kind: u8,
    _credential: &[u8],
) -> B256 {
    todo!("#20")
}

/// Ballot metadata bytes, not hashed: `abi.encode("rayshomar/ballot/v1", uint256 chain_id,
/// address bbsc, bytes32 eligibility_leaf)` ([DF-17], data formats §3).
pub fn ballot_metadata(_chain_id: U256, _bbsc: Address, _eligibility_leaf: B256) -> Vec<u8> {
    todo!("#20")
}

/// `session_id = keccak256(abi.encode("rayshomar/dkg/v1", uint256 chain_id, address bbsc))`
/// ([DF-17], data formats §3).
pub fn session_id(_chain_id: U256, _bbsc: Address) -> B256 {
    todo!("#20")
}

/// No-chain board entry hash: `keccak256(abi.encode("rayshomar/board/v1", uint64 seq,
/// bytes32 prev_hash, uint8 kind, bytes payload, uint64 timestamp))` ([DF-17], data formats §6).
pub fn board_entry_hash(
    _seq: u64,
    _prev_hash: B256,
    _kind: u8,
    _payload: &[u8],
    _timestamp: u64,
) -> B256 {
    todo!("#20")
}

/// Submission receipt hash: `keccak256(abi.encode("rayshomar/receipt/v1", bytes32 user_op_hash,
/// address bbsc, uint64 received_at))` ([DF-17], data formats §3).
pub fn receipt_hash(_user_op_hash: B256, _bbsc: Address, _received_at: u64) -> B256 {
    todo!("#20")
}

/// Election reference: `keccak256(abi.encode("rayshomar/election/v1", bytes32 core_instance_id,
/// bytes16 election_id, uint32 attempt_no))` ([DF-17], data formats §3).
pub fn election_ref(
    _core_instance_id: B256,
    _election_id: FixedBytes<16>,
    _attempt_no: u32,
) -> B256 {
    todo!("#20")
}

/// `config_hash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`; it does not
/// cover the eligibility root or the leaf list ([DF-07], data formats §3).
pub fn config_hash(_config: &ElectionConfig, _parties: &[Party], _t: u8) -> B256 {
    todo!("#20")
}

/// No-chain board ID: the attempt's UUID left-padded to an address,
/// `address(uint160(uint128(attempt_id)))` ([DF-17], data formats §5).
pub fn board_id(_attempt_id: FixedBytes<16>) -> Address {
    todo!("#20")
}

impl BlobRef {
    /// Whether fetched bytes are the referenced object: `keccak256(bytes) == hash`, and the
    /// length equals `size` ([DF-05], data formats §4).
    pub fn matches(&self, _bytes: &[u8]) -> bool {
        todo!("#20")
    }
}
