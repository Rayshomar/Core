// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @title Shared configuration types of the BBSC
/// @notice The configuration group of a BBSC (contracts/Design.md §2.1), its party entry and the
/// BlobRef (docs/protocols/data-formats.md §4). Defined once here and bound in Rust with alloy's
/// `sol!` (ADR-0065 point 1), so Solidity and Rust ABI-encode the same bytes.
/// @dev Field types that the docs do not fix are **Proposed** (ADR-0065 Follow-ups) until the owner
/// confirms them; each is marked below. Adding, removing or reordering a field changes `config_hash`
/// and so needs a new tag version (`rayshomar/config/v2`). `allowed_origins` is deferred after v1
/// (ADR-0068) and not part of this version.

/// @notice Reference to a large object stored under the attempt's storage strategy (BA-11).
/// @dev [DF-05] Every consumer checks `keccak256(bytes) == hash` before using fetched bytes.
/// Encoded as `abi.encode(blobRef)`.
struct BlobRef {
    /// @dev `1` calldata/event, `2` contract storage, `3` off-chain DA.
    uint8 strategy;
    /// @dev keccak256 of the serialized bytes; always present.
    bytes32 hash;
    /// @dev Byte length of the serialized bytes.
    uint64 size;
    /// @dev `ipfs://<CID>` for off-chain objects; empty otherwise.
    string uri;
}

/// @notice SHA-256 digest of one pinned WASM artifact, taken from a signed release manifest (BA-24).
/// @dev **Proposed:** a list of (name, digest) pairs rather than one field per module, so the JS
/// glue and later modules need no new struct version.
struct WasmDigest {
    /// @dev Artifact name as in the release manifest, e.g. `encryption`.
    string name;
    /// @dev SHA-256 of the artifact (the Subresource Integrity value, data formats §3).
    bytes32 digest;
}

/// @notice One key holder of the ordered party list (key generation §1). The party index is the
/// entry's position in the list.
/// @dev **Proposed:** an authority is its eligibility leaf plus its SPK credential, so its agent can
/// find its own SPK ([KG-06]); Core-API's entry has `leaf = 0`, kind `2` and the operator address.
struct Party {
    /// @dev The authority's eligibility leaf; zero for Core-API.
    bytes32 leaf;
    /// @dev Credential kind code of eligibility §1: `1` P-256, `2` secp256k1 (authorities never use `3`).
    uint8 kind;
    /// @dev The stored credential: P-256 `x‖y` (64 bytes) or an address (20 bytes).
    bytes credential;
}

/// @notice The tally verifiers and their thresholds, which the authorities approve in DKG round 0
/// (BA-21, BA-22).
struct VerifierPolicy {
    /// @dev Tally verifier set; never includes Core-API's operator.
    address[] verifiers;
    /// @dev Number of verifier attestations required, *q* ≥ 2.
    uint16 q;
    /// @dev Minimum number of counted ballots before decryption.
    uint32 minCounted;
}

/// @notice The deadline durations of BA-16, in seconds; each exceeds the chain's forced-inclusion delay.
struct Deadlines {
    /// @dev Length of each DKG round.
    uint32 dkgRoundSecs;
    /// @dev Time after the end in which every ballot gets a final status.
    uint32 verificationWindowSecs;
    /// @dev Time after `postTally` for *q* tally attestations.
    uint32 attestationWindowSecs;
    /// @dev Time after the decryption window opens for *t* partials.
    uint32 decryptionWindowSecs;
    /// @dev Time after the decryption window ends for *q* result attestations.
    uint32 resultWindowSecs;
}

/// @notice The configuration group of a BBSC: every field is set at deployment and never changes.
/// @dev [DF-07] `config_hash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`,
/// with `Party[] parties` and `uint8 t`; it does not cover the eligibility root or the leaf list.
/// Field order, the integer widths, the enum codes and the grouping are **Proposed**. The verifier
/// policy and the deadlines are sub-structs because alloy's `sol!` encodes tuples of at most 24 fields.
struct ElectionConfig {
    /// @dev Election reference: `keccak256(abi.encode("rayshomar/election/v1", bytes32
    /// core_instance_id, bytes16 election_id, uint32 attempt_no))` ([DF-17], ADR-0069).
    bytes32 electionRef;
    /// @dev Election title.
    string name;
    /// @dev Voting window start, Unix seconds.
    uint64 startTime;
    /// @dev Voting window end, Unix seconds; ballots at or after it are rejected.
    uint64 endTime;
    /// @dev Ballot type `id`, e.g. `single_choice/v1` (ballot types §1).
    string ballotTypeId;
    /// @dev The parameter bytes `abi.encode(type_id, params)`; its `hash` is `params_hash` ([BT-14]).
    BlobRef ballotParams;
    /// @dev Tally width *W* in bits (ballot types §1.2).
    uint8 tallyWidth;
    /// @dev Re-voting policy (BA-20): **Proposed** codes `1` single, `2` last_counts.
    uint8 revotePolicy;
    /// @dev Storage strategy (BA-11), the BlobRef codes: `1` calldata, `2` storage, `3` offchain.
    uint8 storageStrategy;
    /// @dev Protocol version, e.g. `1`.
    string protocolVersion;
    /// @dev TFHE-rs version, e.g. `1.8.0`.
    string tfheVersion;
    /// @dev TFHE parameter-set identifier.
    string tfheParams;
    /// @dev DKG backend ID, e.g. `zama-threshold/v1`; from a signed release manifest (BA-24).
    string backendId;
    /// @dev `ZkComputeLoad` of the ballot proofs (BA-09): **Proposed** codes `1` proof, `2` verify.
    uint8 zkComputeLoad;
    /// @dev Whether the result includes the invalid-ballot count (BA-04).
    bool reportInvalid;
    /// @dev WASM artifact digests from a signed release manifest (BA-24).
    WasmDigest[] wasmDigests;
    /// @dev Core-API's operator address.
    address coreOperator;
    /// @dev The DSC that deployed this BBSC.
    address dsc;
    /// @dev The SACs registered for this election.
    address[] sacs;
    /// @dev Tally verifiers, *q* and `min_counted`.
    VerifierPolicy verifierPolicy;
    /// @dev Ballot cap per credential, rejected ballots included (BA-20).
    uint16 maxBallotsPerLeaf;
    /// @dev Deadline durations.
    Deadlines deadlines;
    /// @dev Permissioned-chain label: no guarantee against the chain operator (BA-10).
    bool chainPermissioned;
}
