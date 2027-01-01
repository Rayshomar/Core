// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IFinishing} from "./IFinishing.sol";
import {BlobRef, ElectionConfig, Party} from "./ElectionConfig.sol";

/// @notice Eligibility data committed at deployment.
struct Eligibility {
    /// @dev Root of the eligibility Merkle tree.
    bytes32 root;
    /// @dev Published leaf list.
    BlobRef leafList;
    /// @dev Published registration statistics.
    BlobRef registrationStats;
    /// @dev Number of eligible voter leaves.
    uint32 voterCount;
    /// @dev Number of eligible authority leaves.
    uint32 authorityCount;
}

/// @notice Inline bytes for the BlobRefs in the configuration and eligibility groups.
/// @dev **Proposed** layout. An off-chain reference has an empty corresponding byte string.
struct ConfigurationPayloads {
    /// @dev Serialized ballot parameters.
    bytes ballotParams;
    /// @dev Serialized leaf list.
    bytes leafList;
    /// @dev Serialized registration statistics.
    bytes registrationStats;
}

/// @notice Public output references of the DKG ceremony.
struct PublishedKeys {
    /// @dev Encryption key.
    BlobRef ek;
    /// @dev Evaluation key, always off-chain.
    BlobRef evk;
    /// @dev Common reference string.
    BlobRef crs;
    /// @dev Verification data, in party-list order.
    BlobRef[] vks;
    /// @dev Hash of the DKG transcript.
    bytes32 transcriptHash;
}

/// @notice Inline bytes for the published key references.
/// @dev **Proposed** layout. The evaluation key has no inline payload.
struct KeyPayloads {
    /// @dev Serialized encryption key.
    bytes ek;
    /// @dev Serialized common reference string.
    bytes crs;
    /// @dev One byte string per party, empty for an off-chain reference.
    bytes[] vks;
}

/// @notice An append-only DKG transcript entry.
/// @dev **Proposed** layout. Party indices are one-based and match the ordered party list.
struct DkgRecord {
    /// @dev Ceremony round, starting at zero.
    uint16 round;
    /// @dev Sender party index derived from the authenticated sender.
    uint16 from;
    /// @dev Recipient party index or 0xffff for broadcast, as in the no-chain board.
    uint16 to;
    /// @dev Reference to the message bytes.
    BlobRef data;
}

/// @notice An on-chain ballot and its verification status.
struct BallotRecord {
    /// @dev Eligibility leaf that submitted the ballot.
    bytes32 leaf;
    /// @dev Keccak-256 of the entire serialized ballot payload.
    bytes32 payloadHash;
    /// @dev Submission block number.
    uint64 blockNumber;
    /// @dev Length of the submitted bytes.
    uint32 size;
    /// @dev Write-once final status. Initially Pending.
    IBulletinBoard.BallotStatus status;
    /// @dev Proposed rejection reason code. Zero for all other statuses.
    uint64 reason;
}

/// @title Bulletin Board for a single election attempt
/// @notice Freezes election parameters and records the attempt's DKG and lifecycle on chain.
/// @dev **Proposed** ABI, event layouts, and error selectors. The shared ElectionConfig encoding
/// follows ADR-0065. A DSC deploys and initializes the board atomically (contracts/Design.md §6).
interface IBulletinBoard is IFinishing {
    /// @notice Lifecycle phases in contracts/Design.md §2.2.
    /// @dev **Proposed** Uninitialized sentinel and numeric codes.
    enum Phase {
        Uninitialized,
        Locked,
        Open,
        Closed,
        Tallying,
        Finished,
        Cancelled,
        Failed
    }

    /// @notice The caller is unauthorized for this operation or party.
    error Unauthorized();
    /// @notice The board has already been initialized.
    error AlreadyInitialized();
    /// @notice The operation is unavailable in the current phase.
    error InvalidPhase();
    /// @notice The party threshold or party list is invalid.
    error InvalidParties();
    /// @notice The verifier threshold, counted minimum or verifier set is invalid.
    error InvalidVerifiers();
    /// @notice The reference, storage strategy or inline bytes are invalid for the object.
    error InvalidBlob();
    /// @notice The DKG recipient is neither a party nor broadcast.
    error InvalidRecipient();
    /// @notice The number of verification references differs from the number of parties.
    error InvalidVerificationKeyCount();
    /// @notice The public key references and ceremony transcript have already been committed.
    error KeysAlreadyPublished();
    /// @notice The operator has yet to publish the key references.
    error KeysMissing();
    /// @notice The voting window has expired.
    error VotingEnded();
    /// @notice The DKG abort reason is empty.
    error MissingAbortReason();

    /// @notice Records configuration, frozen parties and eligibility (board entry kind 1).
    /// @param config The frozen election configuration.
    /// @param parties The ordered party list, Core-API last.
    /// @param t The threshold for decryption.
    /// @param eligibilityData The frozen eligibility group.
    /// @param payloads The bytes carried by the event for calldata strategy objects.
    event ConfigurationInitialized(
        ElectionConfig config, Party[] parties, uint8 t, Eligibility eligibilityData, ConfigurationPayloads payloads
    );

    /// @notice Appends a DKG transcript entry (board entry kind 4).
    /// @param index Zero-based position in the transcript.
    /// @param leaf Sender's party-list leaf, zero for Core-API.
    /// @param message Persisted transcript record, including the sender index.
    /// @param payload The message bytes for the calldata strategy, empty otherwise.
    event DkgMessagePosted(uint256 indexed index, bytes32 indexed leaf, DkgRecord message, bytes payload);

    /// @notice Records the one-time DKG publication (the publishKeys transition under board entry kind 9).
    /// @param keys The key references and transcript hash.
    /// @param payloads The bytes carried by the event for calldata strategy objects.
    event KeysPublished(PublishedKeys keys, KeyPayloads payloads);

    /// @notice Records a phase change (board entry kind 9).
    /// @param from The former phase.
    /// @param to The new phase.
    /// @param reason The failure reason for abort or fail, empty otherwise.
    /// @param blame The blame reference for an abort, an empty reference otherwise.
    /// @param payload The blame bytes when their strategy is calldata, empty otherwise.
    event PhaseChanged(Phase indexed from, Phase indexed to, string reason, BlobRef blame, bytes payload);

    /// @notice Initializes the board exactly once and enters Locked.
    /// @dev [SM-01] [SM-16] [TD-02] [TD-03] The deploying DSC alone can initialize. It must
    /// match config.dsc. The operator address is excluded from the verifier set and from authority
    /// credentials. The development backend insecure-dev/v1 alone permits a single verifier attestation.
    /// [TD-17] The counted minimum must be positive.
    /// @param config The election configuration.
    /// @param parties The one-based ordered party list, with Core-API last.
    /// @param t The decryption threshold, at least two and at most the party count.
    /// @param eligibilityData Frozen eligibility data, external to the configuration hash.
    /// @param payloads Inline parameter, leaf-list and registration-statistics bytes.
    function initialize(
        ElectionConfig calldata config,
        Party[] calldata parties,
        uint8 t,
        Eligibility calldata eligibilityData,
        ConfigurationPayloads calldata payloads
    ) external;

    /// @notice Returns the round-zero configuration commitment, or zero before initialization.
    /// @dev [DF-07] Commits to the configuration, ordered parties and t under rayshomar/config/v1.
    /// @return digest The configuration hash.
    function configHash() external view returns (bytes32 digest);

    /// @notice Returns the attempt's current phase.
    /// @return current The current phase.
    function phase() external view returns (Phase current);

    /// @notice Returns the frozen election configuration.
    /// @return config The configuration.
    function configuration() external view returns (ElectionConfig memory config);

    /// @notice Returns the frozen ballot type.
    /// @dev [BT-01] Set at initialization.
    /// @return id The ballot type identifier.
    function ballotTypeId() external view returns (string memory id);

    /// @notice Returns the frozen ballot parameter hash.
    /// @dev [BT-01] Set at initialization.
    /// @return digest The ballot parameter hash.
    function paramsHash() external view returns (bytes32 digest);

    /// @notice Returns the frozen eligibility group.
    /// @return data The root, references and counts.
    function eligibility() external view returns (Eligibility memory data);

    /// @notice Returns the party list and threshold.
    /// @return parties Ordered parties, with Core-API last.
    /// @return t The decryption threshold.
    function keyHolders() external view returns (Party[] memory parties, uint8 t);

    /// @notice Looks up a party-list leaf.
    /// @param leaf The authority leaf, or zero for Core-API.
    /// @return index The one-based party index, or zero when absent.
    function partyIndex(bytes32 leaf) external view returns (uint16 index);

    /// @notice [BS-09] Constant-size state for paymaster validation, without loading stored payloads.
    function sponsorshipState(bytes32 leaf) external view returns (bool published, bool blocked, bool contributed);

    /// @notice Reads the configuration payloads held in contract storage.
    /// @return payloads Stored ballot parameters, leaf list and registration statistics.
    function storedConfigurationPayloads() external view returns (ConfigurationPayloads memory payloads);

    /// @notice Appends a message from a party while Locked, before the transcript is committed.
    /// @dev [SM-32] Only a configured SAC may submit for an authority leaf. The operator may
    /// submit only for Core-API, using its zero leaf. [DF-05] Inline bytes match their BlobRef.
    /// @param leaf The sender's party-list leaf.
    /// @param round The ceremony round.
    /// @param to The one-based recipient index, or 0xffff for broadcast.
    /// @param data The reference using the attempt's storage strategy.
    /// @param payload The inline bytes, empty for off-chain data.
    function postDkgMessage(bytes32 leaf, uint16 round, uint16 to, BlobRef calldata data, bytes calldata payload)
        external;

    /// @notice Returns the number of messages in the append-only transcript.
    /// @return count The message count.
    function dkgMessageCount() external view returns (uint256 count);

    /// @notice Reads one transcript entry and its bytes when held in contract storage.
    /// @param index The zero-based entry index.
    /// @return message The persisted transcript record.
    /// @return payload The stored message bytes, empty for other strategies.
    function dkgMessage(uint256 index) external view returns (DkgRecord memory message, bytes memory payload);

    /// @notice Commits the transcript hash and public key references once, while Locked.
    /// @dev The operator alone may publish. The evaluation key is off-chain and verification
    /// data has one entry per party. Off-chain availability is checked outside the contract.
    /// @param keys The key references and transcript hash.
    /// @param payloads Inline key and verification bytes.
    function publishKeys(PublishedKeys calldata keys, KeyPayloads calldata payloads) external;

    /// @notice Reads the committed public outputs and publication flag.
    /// @return keys The key references and transcript hash.
    /// @return published Whether the outputs were published.
    function publishedKeys() external view returns (PublishedKeys memory keys, bool published);

    /// @notice Reads the key payloads held in contract storage.
    /// @return payloads Stored encryption key, CRS and verification bytes.
    function storedKeyPayloads() external view returns (KeyPayloads memory payloads);

    /// @notice Opens voting after the operator has published the keys while Locked.
    function unlock() external;

    /// @notice Fails the attempt when DKG cannot complete, while Locked.
    /// @dev Only the operator may abort.
    /// @param reason The failure reason recorded for this attempt.
    /// @param blame Reference to the blame output.
    /// @param payload The inline blame bytes, empty for off-chain data.
    function abort(string calldata reason, BlobRef calldata blame, bytes calldata payload) external;

    /// @notice Reads the DKG abort output.
    /// @return reason The recorded abort reason, empty before an abort.
    /// @return blame The reference to the blame output.
    /// @return payload The blame bytes when held in contract storage.
    function abortInfo() external view returns (string memory reason, BlobRef memory blame, bytes memory payload);

    /// @notice Cancels a Locked or Open attempt before the voting window expires.
    /// @dev Only the operator may cancel.
    function cancel() external;

    /// @notice Proposed status codes shared with the no-chain board.
    enum BallotStatus {
        Pending,
        Verified,
        Rejected,
        Skipped
    }

    /// @notice The voter leaf belongs to a key holder.
    error PartyLeaf();
    /// @notice The sender, weight and proof do not identify an eligible self-pay voter.
    error InvalidVoterProof();
    /// @notice The chain timestamp is before the start of voting.
    error VotingNotStarted();
    /// @notice The chain timestamp is before the end of voting.
    error VotingNotEnded();
    /// @notice This leaf has reached the configured submission cap.
    error BallotCapReached();
    /// @notice The frozen re-voting policy code is unsupported.
    error InvalidRevotePolicy();
    /// @notice The leaf's latest ballot is pending or verified under the single policy.
    error RevoteNotAllowed();
    /// @notice The ballot payload is empty or over MAX_BALLOT_BYTES.
    error InvalidBallotSize();
    /// @notice No ballot exists at that index or for that leaf.
    error UnknownBallot();
    /// @notice The verification arrays have different lengths.
    error InvalidVerificationBatch();
    /// @notice The ballot already has a final status.
    error FinalBallotStatus();
    /// @notice The status or its witness is invalid.
    error InvalidBallotStatus();

    /// @notice Records the ballot at a zero-based index (board entry kind 2).
    /// @param leaf The submitting voter leaf.
    /// @param index The position of the ballot in submission order.
    /// @param payloadHash Keccak-256 of the submitted bytes.
    /// @param data Ballot bytes for calldata and offchain modes, empty in storage mode.
    event BallotSubmitted(bytes32 indexed leaf, uint64 indexed index, bytes32 indexed payloadHash, bytes data);

    /// @notice Records one final ballot status (board entry kind 3).
    /// @param index The ballot index.
    /// @param status The new final status.
    /// @param witness Zero for verification, a reason code for rejection, or a newer ballot index for a skip.
    event BallotVerified(uint64 indexed index, BallotStatus status, uint64 witness);

    /// @notice [BS-22] Provisional maximum in bytes, shared by every storage strategy.
    /// @return limit The largest accepted payload.
    function MAX_BALLOT_BYTES() external view returns (uint256 limit);

    /// @notice Records a pending ballot submitted by a registered SAC.
    /// @dev [BS-12] [BS-13] [BS-14] [BS-15] [BS-16] [BS-22] [BS-23] [SM-09] [SM-35]
    /// The SAC authenticates the voter leaf. The board refuses party leaves and applies the
    /// Open phase, half-open voting window, per-leaf cap, re-voting policy and payload limit.
    /// @param leaf The authenticated eligibility leaf.
    /// @param data The entire nonempty serialized ballot payload.
    function submitBallot(bytes32 leaf, bytes calldata data) external;

    /// @notice Records a pending ballot submitted by the wallet committed in a voter leaf.
    /// @dev [BS-14] [BS-15] [BS-16] [BS-22] [BS-23] [SM-09] The same rules as submitBallot
    /// apply after checking the StandardMerkleTree proof of the caller's kind-3 voter leaf.
    /// @param weight The voter weight committed in that leaf.
    /// @param proof The sorted-pair Merkle proof against the frozen eligibility root.
    /// @param data The entire nonempty serialized ballot payload.
    function submitBallotDirect(uint64 weight, bytes32[] calldata proof, bytes calldata data) external;

    /// @notice Posts final ballot statuses in array order, atomically, in Open or Closed.
    /// @dev [BS-19] [SM-36] Through the verification deadline, only the operator can change a Pending status.
    /// Skipped requires last_counts and a newer, already Verified ballot of the same leaf, including one set earlier in this call.
    /// @param indices The zero-based ballot indices.
    /// @param statuses The final status codes (1 Verified, 2 Rejected, 3 Skipped).
    /// @param witnesses Zero for Verified, a reason code for Rejected, or a verified index for Skipped.
    /// Proposed reason codes 1 through 10 correspond to protocol::fhe::Error names UnknownParams,
    /// InvalidShape, TooLarge, Malformed, NotConformant, PayloadHashMismatch, HashMismatch,
    /// ProofRejected, NoCastingKey and Serialization. Zero is unspecified.
    function postVerification(uint64[] calldata indices, uint8[] calldata statuses, uint64[] calldata witnesses)
        external;

    /// @notice The operator closes Open voting early, strictly before endTime (BA-15).
    function stop() external;

    /// @notice The operator closes Open voting at or after endTime (BA-15).
    function close() external;

    /// @notice Returns an existing ballot's record.
    /// @param index The zero-based ballot index.
    /// @return record The ballot and its current status.
    function ballot(uint64 index) external view returns (BallotRecord memory record);

    /// @notice Returns an existing ballot's bytes in storage mode.
    /// @param index The zero-based ballot index.
    /// @return data The stored payload, empty in calldata and offchain modes.
    function storedBallot(uint64 index) external view returns (bytes memory data);

    /// @notice Returns one leaf's ballot indices in submission order.
    /// @param leaf The ballot's eligibility leaf.
    /// @return indices The zero-based indices.
    function ballotIndices(bytes32 leaf) external view returns (uint64[] memory indices);

    /// @notice Returns the total submitted by a leaf, including rejected ballots.
    /// @param leaf The ballot's eligibility leaf.
    /// @return count The leaf's submissions so far.
    function leafBallotCount(bytes32 leaf) external view returns (uint256 count);

    /// @notice Returns the most recent ballot index of a leaf. Reverts if the leaf has no ballots.
    /// @param leaf The ballot's eligibility leaf.
    /// @return index The zero-based index of its latest ballot.
    function latestBallotIndex(bytes32 leaf) external view returns (uint64 index);

    /// @notice Returns the total ballots submitted, including all statuses.
    /// @return count The number of ballots.
    function ballotCount() external view returns (uint64 count);

    /// @notice Returns the number of submitted ballots with a particular status.
    /// @param status The status to count.
    /// @return count The number of ballots currently at that status.
    function ballotStatusCount(BallotStatus status) external view returns (uint64 count);
}
