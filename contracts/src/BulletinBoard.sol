// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IFinishing} from "./interfaces/IFinishing.sol";
import {BoardSetup, BoardState} from "./BoardSetup.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

import {
    BallotRecord,
    BlobRef,
    ConfigurationPayloads,
    DkgRecord,
    ElectionConfig,
    Eligibility,
    IBulletinBoard,
    KeyPayloads,
    Party,
    PublishedKeys
} from "./interfaces/IBulletinBoard.sol";

/// @notice On-chain record for one election attempt.
/// @dev The deploying DSC initializes this instance in the deployment transaction (BA-14).
contract BulletinBoard is IBulletinBoard, BoardState {
    address private immutable _deployer = msg.sender;
    // Keep the two large setup routines outside the EIP-170 runtime limit. No fallback or upgrade path.
    address private immutable _setup = address(new BoardSetup());

    DkgRecord[] private _transcript;
    mapping(uint256 index => bytes payload) private _storedMessages;
    string private _abortReason;
    BlobRef private _blame;
    bytes private _storedBlame;

    uint64 private _ballotCount;
    mapping(uint64 index => BallotRecord record) private _ballots;
    mapping(uint64 index => bytes payload) private _storedBallots;
    mapping(bytes32 leaf => uint64[] indices) private _leafBallots;
    mapping(BallotStatus status => uint64 count) private _statusCounts;

    // Secondary index of verified statuses. Verification batches can arrive out of ballot order.
    mapping(bytes32 leaf => uint64) private _latestVerifiedPlusOne;
    uint64 private _verifiedLeaves;
    BlobRef private _countedList;
    BlobRef private _cipherTally;
    bytes private _storedIndices;
    bytes private _storedTally;
    uint256 private _attestationDeadline;
    uint256 private _decryptionDeadline;
    uint256 private _resultDeadline;

    struct Contribution {
        BlobRef data;
        bytes payload;
        uint8 finding;
    }

    struct Vote {
        bool attested;
        bytes32 digest;
    }

    mapping(uint16 party => Contribution) private _partials;
    /// @inheritdoc IFinishing
    mapping(address => bool) public override tallyAttested;
    /// @inheritdoc IFinishing
    uint256 public override tallyAttestationCount;
    /// @inheritdoc IFinishing
    uint256 public override partialCount;
    /// @inheritdoc IFinishing
    mapping(address => Vote) public override resultAttestation;
    /// @inheritdoc IFinishing
    mapping(bytes32 => uint256) public override resultAttestationCount;
    bool private _resultQuorum;
    bytes private _result;
    bytes32 private _resultHash;
    /// @inheritdoc IFinishing
    string public override failureReason;

    /// @inheritdoc IBulletinBoard
    function initialize(
        ElectionConfig calldata,
        Party[] calldata,
        uint8,
        Eligibility calldata,
        ConfigurationPayloads calldata
    ) external override {
        if (msg.sender != _deployer) revert Unauthorized();
        Address.functionDelegateCall(_setup, msg.data);
    }

    /// @inheritdoc IBulletinBoard
    function configHash() external view override returns (bytes32 digest) {
        return _configHash;
    }

    /// @inheritdoc IBulletinBoard
    function phase() external view override returns (Phase current) {
        return _phase;
    }

    /// @inheritdoc IBulletinBoard
    function configuration() external view override returns (ElectionConfig memory config) {
        if (_phase == Phase.Uninitialized) return config;
        return abi.decode(_encodedConfiguration, (ElectionConfig));
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [BT-01] Read from the immutable configuration group.
    function ballotTypeId() external view override returns (string memory id) {
        return _ballotTypeId;
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [BT-01] The BlobRef commits to the canonical ballot parameter bytes.
    function paramsHash() external view override returns (bytes32 digest) {
        return _paramsHash;
    }

    /// @inheritdoc IBulletinBoard
    function eligibility() external view override returns (Eligibility memory data) {
        return _eligibility;
    }

    /// @inheritdoc IBulletinBoard
    function keyHolders() external view override returns (Party[] memory parties, uint8 t) {
        return (_parties, _threshold);
    }

    /// @inheritdoc IBulletinBoard
    function partyIndex(bytes32 leaf) external view override returns (uint16 index) {
        return _partyIndices[leaf];
    }

    /// @inheritdoc IBulletinBoard
    function storedConfigurationPayloads() external view override returns (ConfigurationPayloads memory payloads) {
        return _storedConfiguration;
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [SM-32] The sender party comes from the caller and frozen leaf map, never the supplied bytes.
    /// [DF-05] Both inline modes check the reference against the payload before the append.
    function postDkgMessage(bytes32 leaf, uint16 round, uint16 to, BlobRef calldata data, bytes calldata payload)
        external
        override
    {
        if (_phase != Phase.Locked) revert InvalidPhase();
        if (_keysPublished) revert KeysAlreadyPublished();

        uint16 sender = _senderParty(leaf);
        if (to != BROADCAST && (to == 0 || to > _parties.length)) revert InvalidRecipient();
        _checkElectionBlob(data, payload);

        uint256 index = _transcript.length;
        DkgRecord memory message = DkgRecord(round, sender, to, data);
        _transcript.push(message);
        if (data.strategy == STORAGE) _storedMessages[index] = payload;
        emit DkgMessagePosted(index, leaf, message, _eventPayload(data, payload));
    }

    function _senderParty(bytes32 leaf) private view returns (uint16 sender) {
        sender = _partyIndices[leaf];
        if (msg.sender == _operator) {
            if (leaf != 0) revert Unauthorized();
        } else if (!_sacs[msg.sender] || leaf == 0 || sender == 0) {
            revert Unauthorized();
        }
    }

    function _checkElectionBlob(BlobRef calldata data, bytes calldata payload) private view {
        if (data.strategy != _storageStrategy) revert InvalidBlob();
        _checkBlob(data, payload);
    }

    /// @inheritdoc IBulletinBoard
    function dkgMessageCount() external view override returns (uint256 count) {
        return _transcript.length;
    }

    /// @inheritdoc IBulletinBoard
    function dkgMessage(uint256 index) external view override returns (DkgRecord memory message, bytes memory payload) {
        return (_transcript[index], _storedMessages[index]);
    }

    /// @inheritdoc IBulletinBoard
    function publishKeys(PublishedKeys calldata, KeyPayloads calldata) external override {
        Address.functionDelegateCall(_setup, msg.data);
    }

    /// @inheritdoc IBulletinBoard
    function publishedKeys() external view override returns (PublishedKeys memory keys, bool published) {
        if (!_keysPublished) return (keys, false);
        return (abi.decode(_encodedKeys, (PublishedKeys)), true);
    }

    /// @inheritdoc IBulletinBoard
    function storedKeyPayloads() external view override returns (KeyPayloads memory payloads) {
        return _storedKeys;
    }

    /// @inheritdoc IBulletinBoard
    function unlock() external override {
        _requireOperator();
        if (_phase != Phase.Locked) revert InvalidPhase();
        if (!_keysPublished) revert KeysMissing();
        _transition(Phase.Open);
    }

    /// @inheritdoc IBulletinBoard
    function abort(string calldata reason, BlobRef calldata blame, bytes calldata payload) external override {
        _requireOperator();
        if (_phase != Phase.Locked) revert InvalidPhase();
        if (bytes(reason).length == 0) revert MissingAbortReason();
        _checkBlob(blame, payload);
        _abortReason = reason;
        _blame = blame;
        if (blame.strategy == STORAGE) _storedBlame = payload;

        _phase = Phase.Failed;
        emit PhaseChanged(Phase.Locked, Phase.Failed, reason, blame, _eventPayload(blame, payload));
    }

    /// @inheritdoc IBulletinBoard
    function abortInfo()
        external
        view
        override
        returns (string memory reason, BlobRef memory blame, bytes memory payload)
    {
        return (_abortReason, _blame, _storedBlame);
    }

    /// @inheritdoc IBulletinBoard
    function cancel() external override {
        _requireOperator();
        if (_phase != Phase.Locked && _phase != Phase.Open) revert InvalidPhase();
        // The voting window uses the chain's timestamp (BA-15).
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp >= _endTime) revert VotingEnded();
        _transition(Phase.Cancelled);
    }

    /// @inheritdoc IBulletinBoard
    uint256 public constant override MAX_BALLOT_BYTES = 36_864;

    /// @inheritdoc IBulletinBoard
    function submitBallot(bytes32 leaf, bytes calldata data) external override {
        if (!_sacs[msg.sender]) revert Unauthorized();
        _submitBallot(leaf, data);
    }

    /// @inheritdoc IBulletinBoard
    function submitBallotDirect(uint64 weight, bytes32[] calldata proof, bytes calldata data) external override {
        bytes32 leaf =
            keccak256(bytes.concat(keccak256(abi.encode(uint8(1), uint8(3), abi.encodePacked(msg.sender), weight))));
        if (!MerkleProof.verifyCalldata(proof, _eligibility.root, leaf)) revert InvalidVoterProof();
        _submitBallot(leaf, data);
    }

    function _submitBallot(bytes32 leaf, bytes calldata data) private {
        if (_phase != Phase.Open) revert InvalidPhase();
        // The voting window uses the chain timestamp (BA-15).
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < _startTime) revert VotingNotStarted();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp >= _endTime) revert VotingEnded();
        if (_partyIndices[leaf] != 0) revert PartyLeaf();
        if (data.length == 0 || data.length > MAX_BALLOT_BYTES) revert InvalidBallotSize();

        uint64[] storage indices = _leafBallots[leaf];
        uint256 count = indices.length;
        if (count >= _maxBallotsPerLeaf) revert BallotCapReached();
        if (_revotePolicy != SINGLE && _revotePolicy != LAST_COUNTS) revert InvalidRevotePolicy();
        // Under single, a ballot can only have a successor once it is irrevocably rejected.
        if (_revotePolicy == SINGLE && count != 0 && _ballots[indices[count - 1]].status != BallotStatus.Rejected) {
            revert RevoteNotAllowed();
        }

        uint64 index = _ballotCount++;
        bytes32 digest = keccak256(data);
        // data.length is bounded by MAX_BALLOT_BYTES and realistic EVM heights fit in uint64.
        // forge-lint: disable-next-line(unsafe-typecast)
        _ballots[index] = BallotRecord(leaf, digest, uint64(block.number), uint32(data.length), BallotStatus.Pending, 0);
        indices.push(index);
        ++_statusCounts[BallotStatus.Pending];

        if (_storageStrategy == STORAGE) {
            _storedBallots[index] = data;
            emit BallotSubmitted(leaf, index, digest, "");
        } else {
            // The offchain strategy only applies to non-ballot objects (BA-11).
            emit BallotSubmitted(leaf, index, digest, data);
        }
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [SM-36] Finalize in order so an earlier entry can witness a later skip.
    function postVerification(uint64[] calldata indices, uint8[] calldata statuses, uint64[] calldata witnesses)
        external
        override
    {
        _requireOperator();
        if (_phase != Phase.Open && _phase != Phase.Closed) revert InvalidPhase();
        _checkDeadline(_verificationDeadline());
        uint256 count = indices.length;
        if (count != statuses.length || count != witnesses.length) revert InvalidVerificationBatch();
        for (uint256 i; i < count; ++i) {
            _finalizeBallot(indices[i], statuses[i], witnesses[i]);
        }
    }

    function _finalizeBallot(uint64 index, uint8 statusCode, uint64 witness) private {
        if (index >= _ballotCount) revert UnknownBallot();
        BallotRecord storage record = _ballots[index];
        if (record.status != BallotStatus.Pending) revert FinalBallotStatus();
        if (statusCode == uint8(BallotStatus.Pending) || statusCode > uint8(BallotStatus.Skipped)) {
            revert InvalidBallotStatus();
        }

        BallotStatus status = BallotStatus(statusCode);
        if (status == BallotStatus.Skipped) {
            if (_revotePolicy != LAST_COUNTS || witness <= index || witness >= _ballotCount) {
                revert InvalidBallotStatus();
            }
            BallotRecord storage newer = _ballots[witness];
            if (newer.leaf != record.leaf || newer.status != BallotStatus.Verified) revert InvalidBallotStatus();
        } else if (status == BallotStatus.Rejected) {
            record.reason = witness;
        } else if (witness != 0) {
            revert InvalidBallotStatus();
        }

        if (status == BallotStatus.Verified) {
            uint64 previous = _latestVerifiedPlusOne[record.leaf];
            if (previous == 0) ++_verifiedLeaves;
            if (index + 1 > previous) _latestVerifiedPlusOne[record.leaf] = index + 1;
        }
        record.status = status;
        --_statusCounts[BallotStatus.Pending];
        ++_statusCounts[status];
        emit BallotVerified(index, status, witness);
    }

    /// @inheritdoc IBulletinBoard
    function stop() external override {
        _requireOperator();
        if (_phase != Phase.Open) revert InvalidPhase();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp >= _endTime) revert VotingEnded();
        _transition(Phase.Closed);
    }

    /// @inheritdoc IBulletinBoard
    function close() external override {
        _requireOperator();
        if (_phase != Phase.Open) revert InvalidPhase();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < _endTime) revert VotingNotEnded();
        _transition(Phase.Closed);
    }

    /// @inheritdoc IBulletinBoard
    function ballot(uint64 index) external view override returns (BallotRecord memory record) {
        if (index >= _ballotCount) revert UnknownBallot();
        return _ballots[index];
    }

    /// @inheritdoc IBulletinBoard
    function storedBallot(uint64 index) external view override returns (bytes memory data) {
        if (index >= _ballotCount) revert UnknownBallot();
        return _storedBallots[index];
    }

    /// @inheritdoc IBulletinBoard
    function ballotIndices(bytes32 leaf) external view override returns (uint64[] memory indices) {
        return _leafBallots[leaf];
    }

    /// @inheritdoc IBulletinBoard
    function sponsorshipState(bytes32 leaf) external view override returns (bool, bool, bool) {
        uint64[] storage indices = _leafBallots[leaf];
        bool blocked = _revotePolicy == SINGLE && indices.length != 0
            && _ballots[indices[indices.length - 1]].status != BallotStatus.Rejected;
        return (_keysPublished, blocked, _partials[_partyIndices[leaf]].data.strategy != 0);
    }

    /// @inheritdoc IBulletinBoard
    function leafBallotCount(bytes32 leaf) external view override returns (uint256 count) {
        return _leafBallots[leaf].length;
    }

    /// @inheritdoc IBulletinBoard
    function latestBallotIndex(bytes32 leaf) external view override returns (uint64 index) {
        uint64[] storage indices = _leafBallots[leaf];
        uint256 count = indices.length;
        if (count == 0) revert UnknownBallot();
        return indices[count - 1];
    }

    /// @inheritdoc IBulletinBoard
    function ballotCount() external view override returns (uint64 count) {
        return _ballotCount;
    }

    /// @inheritdoc IBulletinBoard
    function ballotStatusCount(BallotStatus status) external view override returns (uint64 count) {
        return _statusCounts[status];
    }

    function _verificationDeadline() private view returns (uint256) {
        return uint256(_endTime) + _windows.verificationWindowSecs;
    }

    /// @inheritdoc IFinishing
    function deadlines() external view override returns (uint256, uint256, uint256, uint256) {
        return (_verificationDeadline(), _attestationDeadline, _decryptionDeadline, _resultDeadline);
    }

    function _checkDeadline(uint256 deadline) private view {
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert DeadlinePassed();
    }

    function _requireTallying() private view {
        if (_phase != Phase.Tallying) revert InvalidPhase();
    }

    /// @inheritdoc IFinishing
    function postTally(uint64[] calldata indices, BlobRef calldata cipherTally, bytes calldata payload)
        external
        override
    {
        _requireOperator();
        if (_phase != Phase.Closed) revert InvalidPhase();
        if (_statusCounts[BallotStatus.Pending] != 0) revert PendingBallots();
        if (indices.length != _verifiedLeaves) revert InvalidCountedList();
        for (uint256 i; i < indices.length; ++i) {
            uint64 index = indices[i];
            if (
                index >= _ballotCount || (i != 0 && index <= indices[i - 1])
                    || _latestVerifiedPlusOne[_ballots[index].leaf] != index + 1
            ) revert InvalidCountedList();
        }
        _checkElectionBlob(cipherTally, payload);
        bytes memory encoded = abi.encode(indices);
        bool store = _storageStrategy == STORAGE;
        // ABI arrays contain two header words and one word per index, bounded by transaction calldata.
        // forge-lint: disable-next-line(unsafe-typecast)
        _countedList = BlobRef(store ? STORAGE : CALLDATA, keccak256(encoded), uint64(encoded.length), "");
        _cipherTally = cipherTally;
        if (store) {
            _storedIndices = encoded;
            _storedTally = payload;
        }
        _attestationDeadline = block.timestamp + _windows.attestationWindowSecs;
        emit TallyPosted(
            _countedList,
            cipherTally,
            store ? bytes("") : encoded,
            _eventPayload(cipherTally, payload),
            _attestationDeadline
        );
        _transition(Phase.Tallying);
    }

    /// @inheritdoc IFinishing
    function tally() external view override returns (BlobRef memory, BlobRef memory, bytes memory, bytes memory) {
        return (_countedList, _cipherTally, _storedIndices, _storedTally);
    }

    /// @inheritdoc IFinishing
    function attestTally(bytes32 tallyHash) external override {
        _requireTallying();
        if (!_verifiers[msg.sender]) revert Unauthorized();
        _checkDeadline(_attestationDeadline);
        if (tallyHash != _cipherTally.hash) revert WrongTally();
        if (tallyAttested[msg.sender]) revert AlreadyAttested();
        tallyAttested[msg.sender] = true;
        emit TallyAttested(msg.sender, tallyHash);
        if (++tallyAttestationCount == _quorum && _verifiedLeaves >= _minCounted) {
            _decryptionDeadline = block.timestamp + _windows.decryptionWindowSecs;
            _resultDeadline = _decryptionDeadline + _windows.resultWindowSecs;
            emit DecryptionOpened(_decryptionDeadline, _resultDeadline);
        }
    }

    /// @inheritdoc IFinishing
    function postPartialDecryption(bytes32 leaf, BlobRef calldata data, bytes calldata payload) external override {
        _requireTallying();
        if (_decryptionDeadline == 0) revert WindowNotOpen();
        _checkDeadline(_decryptionDeadline);
        uint16 party = _senderParty(leaf);
        if (leaf != 0 && partialCount == 0) revert OperatorFirst();
        Contribution storage contribution = _partials[party];
        if (contribution.data.strategy != 0) revert DuplicatePartial();
        _checkElectionBlob(data, payload);
        contribution.data = data;
        if (data.strategy == STORAGE) contribution.payload = payload;
        ++partialCount;
        emit PartialPosted(party, leaf, data, _eventPayload(data, payload));
    }

    /// @inheritdoc IFinishing
    function postPartialVerification(uint16 party, bool valid) external override {
        _requireOperator();
        _requireTallying();
        Contribution storage contribution = _partials[party];
        uint8 finding = valid ? 1 : 2;
        if (contribution.data.strategy == 0 || contribution.finding == finding) revert InvalidFinding();
        contribution.finding = finding;
        emit PartialVerified(party, valid);
    }

    /// @inheritdoc IFinishing
    function partialDecryption(uint16 party) external view override returns (BlobRef memory, bytes memory, uint8) {
        Contribution storage contribution = _partials[party];
        return (contribution.data, contribution.payload, contribution.finding);
    }

    /// @inheritdoc IFinishing
    function attestResult(bytes32 resultHash) external override {
        _requireTallying();
        if (!_verifiers[msg.sender]) revert Unauthorized();
        if (_decryptionDeadline == 0) revert WindowNotOpen();
        _checkDeadline(_resultDeadline);
        if (resultAttestation[msg.sender].attested) revert AlreadyAttested();
        resultAttestation[msg.sender] = Vote(true, resultHash);
        if (++resultAttestationCount[resultHash] == _quorum) _resultQuorum = true;
        emit ResultAttested(msg.sender, resultHash);
    }

    /// @inheritdoc IFinishing
    function postResult(bytes calldata data) external override {
        _requireTallying();
        bytes32 digest = keccak256(data);
        if (resultAttestationCount[digest] < _quorum) revert NotAttested();
        _result = data;
        _resultHash = digest;
        emit ResultPosted(digest, data);
        _transition(Phase.Finished);
    }

    /// @inheritdoc IFinishing
    function result() external view override returns (bytes memory, bytes32) {
        return (_result, _resultHash);
    }

    /// @inheritdoc IFinishing
    function fail(string calldata reason) external override {
        _requireOperator();
        bytes32 expected;
        uint256 deadline;
        if (_phase == Phase.Closed) {
            if (_statusCounts[BallotStatus.Pending] == 0) revert InvalidFailure();
            expected = keccak256("verification_timeout");
            deadline = _verificationDeadline();
        } else {
            _requireTallying();
            if (_decryptionDeadline == 0) {
                expected = keccak256("attestation_timeout");
                deadline = _attestationDeadline;
            } else if (partialCount < _threshold) {
                expected = keccak256("threshold_not_reached");
                deadline = _decryptionDeadline;
            } else {
                if (_resultQuorum) revert InvalidFailure();
                expected = keccak256("invalid_partials");
                deadline = _resultDeadline;
            }
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp <= deadline || keccak256(bytes(reason)) != expected) revert InvalidFailure();
        failureReason = reason;
        Phase previous = _phase;
        _phase = Phase.Failed;
        emit PhaseChanged(previous, Phase.Failed, reason, BlobRef(0, 0, 0, ""), "");
    }
}
