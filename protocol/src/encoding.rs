//! Domain-tagged hashes, the shared configuration types and blob references
//! (`docs/protocols/data-formats.md` §3–4 and §6, ADR-0069, ADR-0065).
//!
//! Every function here is the ABI encoding layer: it takes the fields with their Solidity types and
//! returns `abi.encode(tag, field₁, …, fieldₙ)` or its keccak256, never a packed encoding ([DF-17]).
//! The conformance tests in `protocol/tests/encoding_vectors.rs` pin their output to the Foundry
//! vectors in `test-vectors/encodings.json`.

use alloy_primitives::keccak256;
pub use alloy_primitives::{Address, B256, FixedBytes, U256};
use alloy_sol_types::{SolType, sol_data};

use crate::Error;

#[allow(missing_docs)] // the documentation is the NatSpec of the Solidity file
mod sol_types {
    alloy_sol_types::sol!(
        #[sol(all_derives)]
        "../contracts/src/interfaces/ElectionConfig.sol"
    );
}
pub use sol_types::{BlobRef, Deadlines, ElectionConfig, Party, VerifierPolicy, WasmDigest};

/// `reg_msg = keccak256(abi.encode("rayshomar/register/v1", bytes32 core_instance_id,
/// bytes16 election_id, uint32 attempt_no, string external_id, uint8 kind, bytes credential))`
/// ([DF-17], data formats §3). `kind` is a [`CredentialKind`] code.
pub fn reg_msg(
    core_instance_id: B256,
    election_id: FixedBytes<16>,
    attempt_no: u32,
    external_id: &str,
    kind: u8,
    credential: &[u8],
) -> B256 {
    keccak256(<(
        sol_data::String,
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<16>,
        sol_data::Uint<32>,
        sol_data::String,
        sol_data::Uint<8>,
        sol_data::Bytes,
    )>::abi_encode_params(&(
        "rayshomar/register/v1",
        core_instance_id,
        election_id,
        attempt_no,
        external_id,
        kind,
        credential,
    )))
}

/// Ballot metadata bytes, not hashed: `abi.encode("rayshomar/ballot/v1", uint256 chain_id,
/// address bbsc, bytes32 eligibility_leaf)` ([DF-17], data formats §3). In no-chain mode
/// `chain_id = 0` and `bbsc` is the [`board_id`].
pub fn ballot_metadata(chain_id: U256, bbsc: Address, eligibility_leaf: B256) -> Vec<u8> {
    <(
        sol_data::String,
        sol_data::Uint<256>,
        sol_data::Address,
        sol_data::FixedBytes<32>,
    )>::abi_encode_params(&("rayshomar/ballot/v1", chain_id, bbsc, eligibility_leaf))
}

/// Hash a voter's SSK signs over a ballot in no-chain mode: `keccak256(abi.encode(bytes metadata,
/// bytes32 payload_hash))`, with `metadata` the [`ballot_metadata`] bytes ([DF-20], data formats §3,
/// ballot submission §7). The only hash without a tag of its own: the metadata starts with
/// `rayshomar/ballot/v1` (ADR-0069 point 6, ADR-0070).
pub fn no_chain_ballot_signature_hash(metadata: &[u8], payload_hash: B256) -> B256 {
    keccak256(
        <(sol_data::Bytes, sol_data::FixedBytes<32>)>::abi_encode_params(&(metadata, payload_hash)),
    )
}

/// `session_id = keccak256(abi.encode("rayshomar/dkg/v1", uint256 chain_id, address bbsc))`
/// ([DF-17], data formats §3). In no-chain mode `chain_id = 0` and `bbsc` is the [`board_id`].
pub fn session_id(chain_id: U256, bbsc: Address) -> B256 {
    keccak256(
        <(sol_data::String, sol_data::Uint<256>, sol_data::Address)>::abi_encode_params(&(
            "rayshomar/dkg/v1",
            chain_id,
            bbsc,
        )),
    )
}

/// Canonical round-0 approval fields ([KG-08], [SM-20], [SM-27]).
/// Obtain the configuration hash with [`config_hash`] from the same board configuration.
pub struct DkgApproval<'a> {
    /// Approved backend identifier.
    pub backend_id: &'a str,
    /// Approved TFHE parameter-set identifier.
    pub tfhe_params: &'a str,
    /// Party list in board order.
    pub parties: &'a [Party],
    /// Decryption threshold.
    pub t: u8,
    /// Plaintext-bit capacity of the CRS.
    pub crs_max_bits: u32,
    /// Hash of the approved configuration.
    pub config_hash: B256,
    /// Approved verifier set, quorum and minimum counted ballots.
    pub verifier_policy: &'a VerifierPolicy,
}

impl DkgApproval<'_> {
    /// Fixed-size commitment shared by all round-zero messages ([KG-08], [SM-20], [SM-27]).
    pub fn commitment(&self) -> B256 {
        keccak256(self.encode())
    }

    /// Byte length of the canonical ABI encoding, saturating on overflow so callers can
    /// check an input budget before encoding or hashing ([KG-08], [SM-20], [SM-27]).
    pub fn encoded_size(&self) -> usize {
        fn words(len: usize) -> usize {
            len.div_ceil(32)
        }

        // Seven top-level fields, two string lengths, the party array length,
        // three verifier policy fields and the verifier array length.
        let header = 14usize
            .saturating_add(words(self.backend_id.len()))
            .saturating_add(words(self.tfhe_params.len()))
            .saturating_add(self.verifier_policy.verifiers.len());
        self.parties
            .iter()
            .fold(header, |size, party| {
                // Array offset, three party fields, credential length and padded credential.
                size.saturating_add(5 + words(party.credential.len()))
            })
            .saturating_mul(32)
    }

    /// ABI-encoded approval fields for the signed round-0 message ([KG-08], [SM-20], [SM-27]).
    pub fn encode(&self) -> Vec<u8> {
        <(
            sol_data::String,
            sol_data::String,
            sol_data::Array<Party>,
            sol_data::Uint<8>,
            sol_data::Uint<32>,
            sol_data::FixedBytes<32>,
            VerifierPolicy,
        )>::abi_encode_params(&(
            self.backend_id,
            self.tfhe_params,
            self.parties,
            self.t,
            self.crs_max_bits,
            self.config_hash,
            self.verifier_policy.clone(),
        ))
    }
}

/// Digest of the DKG message's typed routing, payload and round-0 approval commitment
/// ([DF-17], [KG-08], [KG-09], [SM-20], [SM-27]). Later rounds use a zero commitment.
pub fn dkg_message_hash(
    session: B256,
    round: u16,
    from: u16,
    to: u16,
    payload: &[u8],
    approval_commitment: B256,
) -> B256 {
    keccak256(<(
        sol_data::String,
        sol_data::FixedBytes<32>,
        sol_data::Uint<16>,
        sol_data::Uint<16>,
        sol_data::Uint<16>,
        sol_data::Bytes,
        sol_data::FixedBytes<32>,
    )>::abi_encode_params(&(
        "rayshomar/dkg-message/v1",
        session,
        round,
        from,
        to,
        payload,
        approval_commitment,
    )))
}

/// Typed HPKE `info` for a DKG private message ([KG-19], [DF-08]).
pub fn dkg_hpke_info(session: B256, round: u16, recipient: u16) -> Vec<u8> {
    <(
        sol_data::String,
        sol_data::FixedBytes<32>,
        sol_data::Uint<16>,
        sol_data::Uint<16>,
    )>::abi_encode_params(&("rayshomar/dkg-hpke/v1", session, round, recipient))
}

/// No-chain board entry hash: `keccak256(abi.encode("rayshomar/board/v1", uint64 seq,
/// bytes32 prev_hash, uint8 kind, bytes payload, uint64 timestamp))` ([DF-17], data formats §6).
/// `kind` is a [`BoardEntryKind`] code.
pub fn board_entry_hash(
    seq: u64,
    prev_hash: B256,
    kind: u8,
    payload: &[u8],
    timestamp: u64,
) -> B256 {
    keccak256(<(
        sol_data::String,
        sol_data::Uint<64>,
        sol_data::FixedBytes<32>,
        sol_data::Uint<8>,
        sol_data::Bytes,
        sol_data::Uint<64>,
    )>::abi_encode_params(&(
        "rayshomar/board/v1",
        seq,
        prev_hash,
        kind,
        payload,
        timestamp,
    )))
}

/// Submission receipt hash: `keccak256(abi.encode("rayshomar/receipt/v1", bytes32 user_op_hash,
/// address bbsc, uint64 received_at))` ([DF-17], data formats §3).
pub fn receipt_hash(user_op_hash: B256, bbsc: Address, received_at: u64) -> B256 {
    keccak256(<(
        sol_data::String,
        sol_data::FixedBytes<32>,
        sol_data::Address,
        sol_data::Uint<64>,
    )>::abi_encode_params(&(
        "rayshomar/receipt/v1",
        user_op_hash,
        bbsc,
        received_at,
    )))
}

/// Election reference: `keccak256(abi.encode("rayshomar/election/v1", bytes32 core_instance_id,
/// bytes16 election_id, uint32 attempt_no))` ([DF-17], data formats §3).
pub fn election_ref(core_instance_id: B256, election_id: FixedBytes<16>, attempt_no: u32) -> B256 {
    keccak256(<(
        sol_data::String,
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<16>,
        sol_data::Uint<32>,
    )>::abi_encode_params(&(
        "rayshomar/election/v1",
        core_instance_id,
        election_id,
        attempt_no,
    )))
}

/// `config_hash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`; it does not
/// cover the eligibility root or the leaf list ([DF-07], data formats §3).
pub fn config_hash(config: &ElectionConfig, parties: &[Party], t: u8) -> B256 {
    keccak256(<(
        sol_data::String,
        ElectionConfig,
        sol_data::Array<Party>,
        sol_data::Uint<8>,
    )>::abi_encode_params(&(
        "rayshomar/config/v1",
        config.clone(),
        parties,
        t,
    )))
}

/// No-chain board ID: the attempt's UUID left-padded to an address,
/// `address(uint160(uint128(attempt_id)))`, that is four zero bytes and the UUID's 16 bytes
/// ([DF-17], data formats §5).
pub fn board_id(attempt_id: FixedBytes<16>) -> Address {
    Address::left_padding_from(attempt_id.as_slice())
}

impl BlobRef {
    /// Whether fetched bytes are the referenced object: `keccak256(bytes) == hash`, and the
    /// length equals `size` ([DF-05], data formats §4).
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && keccak256(bytes) == self.hash
    }

    /// Checks the placement and reference of a board object (BA-11). For inline objects it
    /// checks the size and hash ([DF-05]); for off-chain ones it checks the bare IPFS URI.
    /// Fetched off-chain bytes still need a separate `matches` check.
    pub(crate) fn matches_board_payload(&self, bytes: &[u8]) -> bool {
        match self.strategy {
            1 | 2 => self.uri.is_empty() && self.matches(bytes),
            3 => {
                bytes.is_empty()
                    && self
                        .uri
                        .strip_prefix("ipfs://")
                        .is_some_and(valid_ipfs_authority)
            }
            _ => false,
        }
    }
}

/// Accepts a complete CID written as an unescaped URI authority ([DF-05]).
pub fn valid_ipfs_authority(text: &str) -> bool {
    // A 64-byte multihash plus CID headers fits under this bound even in base2.
    // Allow only the literal RFC 3986 reg-name characters. The signed reference is a bare
    // CID, so no percent escapes, port, userinfo, path, query, or fragment are permitted.
    if text.len() > 1_024
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&byte))
    {
        return false;
    }
    if text.len() == 46 && text.starts_with("Qm") {
        return text
            .parse::<cid::Cid>()
            .is_ok_and(|cid| cid.to_string() == text);
    }
    let Ok((_, decoded)) = cid::multibase::decode(text) else {
        return false;
    };
    let mut bytes = decoded.as_slice();
    cid::Cid::read_bytes(&mut bytes).is_ok_and(|cid| cid.version() == cid::Version::V1)
        && bytes.is_empty()
}

/// Credential kind code of eligibility §1: the `kind` of `reg_msg` and of a [`Party`] ([DF-17],
/// data formats §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CredentialKind {
    /// P-256 public key `x‖y`, 64 bytes (WebAuthn).
    P256 = 1,
    /// secp256k1 SPK, stored as its 20-byte address.
    Secp256k1 = 2,
    /// Externally owned account, its 20-byte address.
    Eoa = 3,
}

impl TryFrom<u8> for CredentialKind {
    type Error = Error;

    fn try_from(code: u8) -> Result<Self, Error> {
        match code {
            1 => Ok(Self::P256),
            2 => Ok(Self::Secp256k1),
            3 => Ok(Self::Eoa),
            _ => Err(Error::UnknownCode(code)),
        }
    }
}

impl From<CredentialKind> for u8 {
    fn from(kind: CredentialKind) -> u8 {
        kind as u8
    }
}

/// Kind of a no-chain board entry: the BBSC event it replaces ([DF-17], data formats §6,
/// ADR-0069 point 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BoardEntryKind {
    /// The attempt's configuration.
    Configuration = 1,
    /// A ballot.
    Ballot = 2,
    /// A ballot's verification status.
    BallotVerification = 3,
    /// A DKG message.
    DkgMessage = 4,
    /// The cipher tally.
    CipherTally = 5,
    /// A tally attestation.
    TallyAttestation = 6,
    /// A partial decryption.
    PartialDecryption = 7,
    /// The result.
    Result = 8,
    /// A state transition.
    Transition = 9,
}

impl TryFrom<u8> for BoardEntryKind {
    type Error = Error;

    fn try_from(code: u8) -> Result<Self, Error> {
        Ok(match code {
            1 => Self::Configuration,
            2 => Self::Ballot,
            3 => Self::BallotVerification,
            4 => Self::DkgMessage,
            5 => Self::CipherTally,
            6 => Self::TallyAttestation,
            7 => Self::PartialDecryption,
            8 => Self::Result,
            9 => Self::Transition,
            _ => return Err(Error::UnknownCode(code)),
        })
    }
}

impl From<BoardEntryKind> for u8 {
    fn from(kind: BoardEntryKind) -> u8 {
        kind as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Credential kind codes 1–3 and board entry kinds 1–9 round-trip; other codes are rejected
    /// ([DF-17], data formats §3 and §6).
    #[test]
    fn kind_codes_round_trip() {
        for code in 0..=u8::MAX {
            match CredentialKind::try_from(code) {
                Ok(k) => assert_eq!(u8::from(k), code),
                Err(e) => assert!(!(1..=3).contains(&code), "{e}"),
            }
            match BoardEntryKind::try_from(code) {
                Ok(k) => assert_eq!(u8::from(k), code),
                Err(e) => assert!(!(1..=9).contains(&code), "{e}"),
            }
        }
        assert!(CredentialKind::try_from(3).is_ok() && BoardEntryKind::try_from(9).is_ok());
    }

    /// [DF-07] Changing any configuration field, a party or *t* changes `config_hash`.
    #[test]
    fn config_hash_covers_every_field() {
        let base = ElectionConfig::default();
        let parties = vec![Party::default(); 2];
        let a = Address::repeat_byte(1);
        let h = B256::repeat_byte(1);
        let edits: Vec<fn(&mut ElectionConfig)> = vec![
            |c| c.electionRef = B256::repeat_byte(1),
            |c| c.name = "x".into(),
            |c| c.startTime = 1,
            |c| c.endTime = 1,
            |c| c.ballotTypeId = "x".into(),
            |c| c.ballotParams.strategy = 1,
            |c| c.ballotParams.hash = B256::repeat_byte(1),
            |c| c.ballotParams.size = 1,
            |c| c.ballotParams.uri = "x".into(),
            |c| c.tallyWidth = 1,
            |c| c.revotePolicy = 1,
            |c| c.storageStrategy = 1,
            |c| c.protocolVersion = "x".into(),
            |c| c.tfheVersion = "x".into(),
            |c| c.tfheParams = "x".into(),
            |c| c.backendId = "x".into(),
            |c| c.zkComputeLoad = 1,
            |c| c.reportInvalid = true,
            |c| c.wasmDigests.push(WasmDigest::default()),
            |c| c.coreOperator = Address::repeat_byte(1),
            |c| c.dsc = Address::repeat_byte(1),
            |c| c.sacs.push(Address::ZERO),
            |c| c.verifierPolicy.verifiers.push(Address::ZERO),
            |c| c.verifierPolicy.q = 1,
            |c| c.verifierPolicy.minCounted = 1,
            |c| c.maxBallotsPerLeaf = 1,
            |c| c.deadlines.dkgRoundSecs = 1,
            |c| c.deadlines.verificationWindowSecs = 1,
            |c| c.deadlines.attestationWindowSecs = 1,
            |c| c.deadlines.decryptionWindowSecs = 1,
            |c| c.deadlines.resultWindowSecs = 1,
            |c| c.chainPermissioned = true,
        ];
        let mut hashes = vec![config_hash(&base, &parties, 2)];
        for edit in edits {
            let mut c = base.clone();
            edit(&mut c);
            hashes.push(config_hash(&c, &parties, 2));
        }
        for (i, p) in [
            Party {
                leaf: h,
                ..Default::default()
            },
            Party {
                kind: 1,
                ..Default::default()
            },
            Party {
                credential: a.to_vec().into(),
                ..Default::default()
            },
        ]
        .into_iter()
        .enumerate()
        {
            let mut ps = parties.clone();
            ps[i % 2] = p;
            hashes.push(config_hash(&base, &ps, 2));
        }
        hashes.push(config_hash(&base, &parties[..1], 2));
        hashes.push(config_hash(&base, &parties, 3));
        let n = hashes.len();
        hashes.sort();
        hashes.dedup();
        assert_eq!(hashes.len(), n, "two edits gave the same config_hash");
    }
}
