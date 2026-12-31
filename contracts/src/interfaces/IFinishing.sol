// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BlobRef} from "./ElectionConfig.sol";

/// @notice Finishing on the bulletin board. All deadlines are inclusive (BA-16).
/// @dev Proposed ABI. The board checks commitments. Verifiers check the payloads (ADR-0075).
interface IFinishing {
    /// @notice One or more ballots still need a final status.
    error PendingBallots();
    /// @notice Indices differ from the ordered counted set.
    error InvalidCountedList();
    /// @notice The action's window has ended.
    error DeadlinePassed();
    /// @notice The decryption gate has not opened.
    error WindowNotOpen();
    /// @notice The attestation targets a different tally.
    error WrongTally();
    /// @notice The verifier already voted on this subject.
    error AlreadyAttested();
    /// @notice Core has not posted its own partial yet.
    error OperatorFirst();
    /// @notice This party already posted a partial.
    error DuplicatePartial();
    /// @notice No partial exists for this party or the finding is unchanged.
    error InvalidFinding();
    /// @notice Too few distinct verifiers attested this result.
    error NotAttested();
    /// @notice The supplied reason does not match a missed deadline.
    error InvalidFailure();

    /// @notice References and calldata bytes for the counted list and cipher tally. Other payloads are empty.
    event TallyPosted(BlobRef countedList, BlobRef cipherTally, bytes indices, bytes payload, uint256 deadline);
    /// @notice An approved account attested the posted tally.
    event TallyAttested(address indexed verifier, bytes32 indexed tallyHash);
    /// @notice The quorum and minimum were met. Both deadlines are now fixed.
    event DecryptionOpened(uint256 decryptionDeadline, uint256 resultDeadline);
    /// @notice Party identified by leaf (zero for Core), with bytes for calldata mode.
    event PartialPosted(uint16 indexed party, bytes32 indexed leaf, BlobRef data, bytes payload);
    /// @notice Operator's informational finding, with no effect on either quorum.
    event PartialVerified(uint16 indexed party, bool valid);
    /// @notice An approved account attested one result hash.
    event ResultAttested(address indexed verifier, bytes32 indexed resultHash);
    /// @notice The final public result and its Keccak digest.
    event ResultPosted(bytes32 indexed resultHash, bytes result);

    /// @notice [TD-05] [TD-17] [DF-25] The operator commits ascending counted indices and a cipher tally
    /// after verification. The list commits to abi.encode(indices), including for an empty list.
    function postTally(uint64[] calldata indices, BlobRef calldata cipherTally, bytes calldata payload) external;

    /// @notice [TD-04] [TD-05] [TD-15] The q-th distinct approved sender opens decryption only at minCounted or above.
    function attestTally(bytes32 tallyHash) external;

    /// @notice [TD-11] [TD-12] [TD-13] [SM-21] [SM-32] [SM-33] [SM-34] [DF-26] Core posts with leaf zero,
    /// then registered SACs post for their authenticated authority leaves. One contribution per party.
    function postPartialDecryption(bytes32 leaf, BlobRef calldata data, bytes calldata payload) external;

    /// @notice Records the operator's latest opinion on an existing one-based party's partial.
    function postPartialVerification(uint16 party, bool valid) external;

    /// @notice [TD-15] [SM-22] One result vote per approved sender from window opening through the result deadline.
    function attestResult(bytes32 resultHash) external;

    /// @notice [SM-22] [DF-27] Anyone may publish bytes whose Keccak digest has a quorum, even after voting on results ends.
    function postResult(bytes calldata result) external;

    /// @notice [BS-24] [TD-17] [SM-23] Operator only, after the applicable deadline. Accepted reasons are
    /// verification_timeout, attestation_timeout, threshold_not_reached and invalid_partials.
    function fail(string calldata reason) external;

    /// @notice Tally references and their inline bytes in storage mode.
    function tally()
        external
        view
        returns (BlobRef memory countedList, BlobRef memory cipherTally, bytes memory indices, bytes memory payload);

    /// @notice Verification, tally attestation, decryption and result deadlines. Unstarted windows return zero.
    function deadlines()
        external
        view
        returns (uint256 verification, uint256 attestation, uint256 decryption, uint256 result);
    /// @notice Whether the account attested the posted tally.
    function tallyAttested(address verifier) external view returns (bool);
    /// @notice Number of distinct accounts that attested the posted tally.
    function tallyAttestationCount() external view returns (uint256);
    /// @notice Number of parties that posted, including Core, regardless of findings.
    function partialCount() external view returns (uint256);
    /// @notice Party reference, storage bytes and finding (0 absent, 1 valid, 2 invalid). Strategy zero means unposted.
    function partialDecryption(uint16 party)
        external
        view
        returns (BlobRef memory data, bytes memory payload, uint8 finding);
    /// @notice Whether the verifier attested a result and which hash.
    function resultAttestation(address verifier) external view returns (bool attested, bytes32 digest);
    /// @notice Distinct result votes for this digest.
    function resultAttestationCount(bytes32 digest) external view returns (uint256);
    /// @notice Finished result bytes and hash, empty and zero before publication.
    function result() external view returns (bytes memory data, bytes32 digest);
    /// @notice The reason recorded by fail, empty otherwise. DKG aborts use abortInfo.
    function failureReason() external view returns (string memory);
}
