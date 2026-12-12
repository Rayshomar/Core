// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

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

/// @notice Immutable election configuration and append-only DKG transcript for one attempt.
/// @dev The deploying DSC initializes this instance in the deployment transaction (BA-14).
contract BulletinBoard is IBulletinBoard {
    uint8 private constant CALLDATA = 1;
    uint8 private constant STORAGE = 2;
    uint8 private constant OFFCHAIN = 3;
    uint16 private constant BROADCAST = type(uint16).max;

    address private immutable _deployer = msg.sender;
    Phase private _phase;

    ElectionConfig private _config;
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
    PublishedKeys private _keys;
    KeyPayloads private _storedKeys;
    bool private _keysPublished;

    string private _abortReason;
    BlobRef private _blame;
    bytes private _storedBlame;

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

        _config = config;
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
        return _config;
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [BT-01] Read from the immutable configuration group.
    function ballotTypeId() external view override returns (string memory id) {
        return _config.ballotTypeId;
    }

    /// @inheritdoc IBulletinBoard
    /// @dev [BT-01] The BlobRef commits to the canonical ballot parameter bytes.
    function paramsHash() external view override returns (bytes32 digest) {
        return _config.ballotParams.hash;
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
        if (msg.sender == _config.coreOperator) {
            if (leaf != 0) revert Unauthorized();
        } else if (!_sacs[msg.sender] || leaf == 0 || sender == 0) {
            revert Unauthorized();
        }
        if (to != BROADCAST && (to == 0 || to > _parties.length)) revert InvalidRecipient();
        if (data.strategy != _config.storageStrategy) revert InvalidBlob();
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
        _keys.ek = keys.ek;
        _keys.evk = keys.evk;
        _keys.crs = keys.crs;
        _keys.transcriptHash = keys.transcriptHash;
        if (keys.ek.strategy == STORAGE) _storedKeys.ek = payloads.ek;
        if (keys.crs.strategy == STORAGE) _storedKeys.crs = payloads.crs;

        KeyPayloads memory eventBytes = KeyPayloads(
            _eventPayload(keys.ek, payloads.ek), _eventPayload(keys.crs, payloads.crs), new bytes[](keys.vks.length)
        );
        for (uint256 i; i < keys.vks.length; ++i) {
            BlobRef calldata vk = keys.vks[i];
            bytes calldata payload = payloads.vks[i];
            _checkBlob(vk, payload);
            _keys.vks.push(vk);
            _storedKeys.vks.push();
            if (vk.strategy == STORAGE) _storedKeys.vks[i] = payload;
            eventBytes.vks[i] = _eventPayload(vk, payload);
        }
        _keysPublished = true;
        emit KeysPublished(keys, eventBytes);
    }

    /// @inheritdoc IBulletinBoard
    function publishedKeys() external view override returns (PublishedKeys memory keys, bool published) {
        return (_keys, _keysPublished);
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
        if (block.timestamp >= _config.endTime) revert VotingEnded();
        _transition(Phase.Cancelled);
    }

    function _requireOperator() private view {
        if (msg.sender != _config.coreOperator) revert Unauthorized();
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

    /// @notice This function awaits ballot implementation.
    error NotImplemented();

    /// @inheritdoc IBulletinBoard
    uint256 public constant override MAX_BALLOT_BYTES = 36_864;

    /// @inheritdoc IBulletinBoard
    function submitBallot(bytes32, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function submitBallotDirect(uint64, bytes32[] calldata, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function postVerification(uint64[] calldata, uint8[] calldata, uint64[] calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function stop() external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function close() external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function ballot(uint64) external pure override returns (BallotRecord memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function storedBallot(uint64) external pure override returns (bytes memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function ballotIndices(bytes32) external pure override returns (uint64[] memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function leafBallotCount(bytes32) external pure override returns (uint256) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function latestBallotIndex(bytes32) external pure override returns (uint64) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function ballotCount() external pure override returns (uint64) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function ballotStatusCount(BallotStatus) external pure override returns (uint64) {
        revert NotImplemented();
    }
}
