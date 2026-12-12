// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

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

/// @notice On-chain configuration, DKG transcript and ballots for one election attempt.
/// @dev The deploying DSC initializes this instance in the deployment transaction (BA-14).
contract BulletinBoard is IBulletinBoard {
    uint8 private constant CALLDATA = 1;
    uint8 private constant STORAGE = 2;
    uint8 private constant OFFCHAIN = 3;
    uint16 private constant BROADCAST = type(uint16).max;
    uint8 private constant SINGLE = 1;
    uint8 private constant LAST_COUNTS = 2;

    address private immutable _deployer = msg.sender;
    Phase private _phase;
    address private _operator;
    uint8 private _storageStrategy;
    uint8 private _revotePolicy;
    uint16 private _maxBallotsPerLeaf;
    uint64 private _startTime;
    uint64 private _endTime;

    // Keep the immutable configuration as ABI bytes and mirror only the frequently read fields.
    // This avoids compiling deep storage copies for its nested arrays and strings.
    bytes private _encodedConfiguration;
    bytes32 private _paramsHash;
    string private _ballotTypeId;
    bytes32 private _configHash;
    Eligibility private _eligibility;
    ConfigurationPayloads private _storedConfiguration;
    Party[] private _parties;
    uint8 private _threshold;
    mapping(bytes32 leaf => uint16 index) private _partyIndices;
    mapping(address account => bool registered) private _sacs;
    mapping(address account => bool registered) private _verifiers;

    DkgRecord[] private _transcript;
    mapping(uint256 index => bytes payload) private _storedMessages;
    // Published references use the same ABI encoding as their getter.
    bytes private _encodedKeys;
    KeyPayloads private _storedKeys;
    bool private _keysPublished;

    string private _abortReason;
    BlobRef private _blame;
    bytes private _storedBlame;

    uint64 private _ballotCount;
    mapping(uint64 index => BallotRecord record) private _ballots;
    mapping(uint64 index => bytes payload) private _storedBallots;
    mapping(bytes32 leaf => uint64[] indices) private _leafBallots;
    mapping(BallotStatus status => uint64 count) private _statusCounts;

    /// @inheritdoc IBulletinBoard
    /// @dev [SM-01] [SM-16] [TD-02] [TD-03] [DF-07] The DSC identity is bound at deployment,
    /// and all three frozen groups are written here before the board enters Locked.
    function initialize(
        ElectionConfig calldata config,
        Party[] calldata parties,
        uint8 t,
        Eligibility calldata eligibilityData,
        ConfigurationPayloads calldata payloads
    ) external override {
        if (msg.sender != _deployer || msg.sender != config.dsc) revert Unauthorized();
        if (_phase != Phase.Uninitialized) revert AlreadyInitialized();
        if (config.storageStrategy < CALLDATA || config.storageStrategy > OFFCHAIN) revert InvalidBlob();

        _freezeParties(parties, t, config.coreOperator);
        _registerVerifiers(config);
        for (uint256 i; i < config.sacs.length; ++i) {
            _sacs[config.sacs[i]] = true;
        }

        _checkBlob(config.ballotParams, payloads.ballotParams);
        _checkBlob(eligibilityData.leafList, payloads.leafList);
        _checkBlob(eligibilityData.registrationStats, payloads.registrationStats);
        if (config.ballotParams.strategy == STORAGE) _storedConfiguration.ballotParams = payloads.ballotParams;
        if (eligibilityData.leafList.strategy == STORAGE) _storedConfiguration.leafList = payloads.leafList;
        if (eligibilityData.registrationStats.strategy == STORAGE) {
            _storedConfiguration.registrationStats = payloads.registrationStats;
        }

        _encodedConfiguration = abi.encode(config);
        _operator = config.coreOperator;
        _storageStrategy = config.storageStrategy;
        _revotePolicy = config.revotePolicy;
        _maxBallotsPerLeaf = config.maxBallotsPerLeaf;
        _startTime = config.startTime;
        _endTime = config.endTime;
        _paramsHash = config.ballotParams.hash;
        _ballotTypeId = config.ballotTypeId;
        _eligibility = eligibilityData;
        _configHash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t));
        emit ConfigurationInitialized(
            config,
            parties,
            t,
            eligibilityData,
            ConfigurationPayloads(
                _eventPayload(config.ballotParams, payloads.ballotParams),
                _eventPayload(eligibilityData.leafList, payloads.leafList),
                _eventPayload(eligibilityData.registrationStats, payloads.registrationStats)
            )
        );
        _transition(Phase.Locked);
    }

    function _freezeParties(Party[] calldata parties, uint8 t, address operator) private {
        uint256 count = parties.length;
        if (t < 2 || t > count || count >= BROADCAST || operator == address(0)) revert InvalidParties();

        bytes32 operatorCredential = keccak256(abi.encodePacked(operator));
        for (uint256 i; i < count - 1; ++i) {
            Party calldata party = parties[i];
            bool p256 = party.kind == 1 && party.credential.length == 64;
            bool independentAddress =
                party.kind == 2 && party.credential.length == 20 && keccak256(party.credential) != operatorCredential;
            // Reject an invalid member or an operator credential presented through a SAC.
            // forge-lint: disable-next-item(require-revert-in-loop)
            if (party.leaf == 0 || _partyIndices[party.leaf] != 0 || !(p256 || independentAddress)) {
                revert InvalidParties();
            }
            // The count above is below the uint16 broadcast sentinel.
            // forge-lint: disable-next-line(unsafe-typecast)
            _partyIndices[party.leaf] = uint16(i + 1);
            _parties.push(party);
        }

        Party calldata core = parties[count - 1];
        if (
            core.leaf != 0 || core.kind != 2 || core.credential.length != 20
                || keccak256(core.credential) != operatorCredential
        ) {
            revert InvalidParties();
        }
        // The count above is below the uint16 broadcast sentinel.
        // forge-lint: disable-next-line(unsafe-typecast)
        _partyIndices[0] = uint16(count);
        _parties.push(core);
        _threshold = t;
    }

    function _registerVerifiers(ElectionConfig calldata config) private {
        uint256 q = config.verifierPolicy.q;
        address[] calldata verifiers = config.verifierPolicy.verifiers;
        uint256 minQuorum = keccak256(bytes(config.backendId)) == keccak256("insecure-dev/v1") ? 1 : 2;
        if (q < minQuorum || q > verifiers.length) revert InvalidVerifiers();

        for (uint256 i; i < verifiers.length; ++i) {
            address verifier = verifiers[i];
            // The quorum counts distinct, usable verifier addresses.
            // forge-lint: disable-next-item(require-revert-in-loop)
            if (verifier == address(0) || verifier == config.coreOperator || _verifiers[verifier]) {
                revert InvalidVerifiers();
            }
            _verifiers[verifier] = true;
        }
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

        uint16 sender = _partyIndices[leaf];
        if (msg.sender == _operator) {
            if (leaf != 0) revert Unauthorized();
        } else if (!_sacs[msg.sender] || leaf == 0 || sender == 0) {
            revert Unauthorized();
        }
        if (to != BROADCAST && (to == 0 || to > _parties.length)) revert InvalidRecipient();
        if (data.strategy != _storageStrategy) revert InvalidBlob();
        _checkBlob(data, payload);

        uint256 index = _transcript.length;
        DkgRecord memory message = DkgRecord(round, sender, to, data);
        _transcript.push(message);
        if (data.strategy == STORAGE) _storedMessages[index] = payload;
        emit DkgMessagePosted(index, leaf, message, _eventPayload(data, payload));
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
    function publishKeys(PublishedKeys calldata keys, KeyPayloads calldata payloads) external override {
        _requireOperator();
        if (_phase != Phase.Locked) revert InvalidPhase();
        if (_keysPublished) revert KeysAlreadyPublished();
        if (keys.vks.length != _parties.length || payloads.vks.length != keys.vks.length) {
            revert InvalidVerificationKeyCount();
        }
        if (keys.evk.strategy != OFFCHAIN) revert InvalidBlob();

        _checkBlob(keys.ek, payloads.ek);
        _checkBlob(keys.evk, payloads.ek[:0]);
        _checkBlob(keys.crs, payloads.crs);
        if (keys.ek.strategy == STORAGE) _storedKeys.ek = payloads.ek;
        if (keys.crs.strategy == STORAGE) _storedKeys.crs = payloads.crs;

        KeyPayloads memory eventBytes = KeyPayloads(
            _eventPayload(keys.ek, payloads.ek), _eventPayload(keys.crs, payloads.crs), new bytes[](keys.vks.length)
        );
        for (uint256 i; i < keys.vks.length; ++i) {
            BlobRef calldata vk = keys.vks[i];
            bytes calldata payload = payloads.vks[i];
            _checkBlob(vk, payload);
            _storedKeys.vks.push();
            if (vk.strategy == STORAGE) _storedKeys.vks[i] = payload;
            eventBytes.vks[i] = _eventPayload(vk, payload);
        }
        _encodedKeys = abi.encode(keys);
        _keysPublished = true;
        emit KeysPublished(keys, eventBytes);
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

    function _requireOperator() private view {
        if (msg.sender != _operator) revert Unauthorized();
    }

    function _transition(Phase next) private {
        Phase previous = _phase;
        _phase = next;
        emit PhaseChanged(previous, next, "", BlobRef(0, 0, 0, ""), "");
    }

    function _checkBlob(BlobRef calldata data, bytes calldata payload) private pure {
        bytes calldata uri = bytes(data.uri);
        if (data.strategy == OFFCHAIN) {
            if (payload.length != 0 || data.hash == 0 || uri.length <= 7 || bytes7(uri[:7]) != "ipfs://") {
                revert InvalidBlob();
            }
        } else if (
            (data.strategy != CALLDATA && data.strategy != STORAGE) || uri.length != 0 || payload.length != data.size
                || keccak256(payload) != data.hash
        ) {
            revert InvalidBlob();
        }
    }

    function _eventPayload(BlobRef calldata data, bytes calldata payload) private pure returns (bytes calldata) {
        return data.strategy == CALLDATA ? payload : payload[:0];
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
}
