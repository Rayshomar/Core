// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Deadlines} from "./interfaces/ElectionConfig.sol";
import {
    BlobRef,
    ConfigurationPayloads,
    ElectionConfig,
    Eligibility,
    IBulletinBoard,
    KeyPayloads,
    Party,
    PublishedKeys
} from "./interfaces/IBulletinBoard.sol";

/// @dev Both contracts inherit the same storage prefix. BoardSetup never accesses later slots.
abstract contract BoardState {
    uint8 internal constant CALLDATA = 1;
    uint8 internal constant STORAGE = 2;
    uint8 internal constant OFFCHAIN = 3;
    uint16 internal constant BROADCAST = type(uint16).max;
    uint8 internal constant SINGLE = 1;
    uint8 internal constant LAST_COUNTS = 2;

    IBulletinBoard.Phase internal _phase;
    address internal _operator;
    uint8 internal _storageStrategy;
    uint8 internal _revotePolicy;
    uint16 internal _maxBallotsPerLeaf;
    uint64 internal _startTime;
    uint64 internal _endTime;

    // Keep the immutable configuration as ABI bytes and mirror only the frequently read fields.
    // This avoids compiling deep storage copies for its nested arrays and strings.
    bytes internal _encodedConfiguration;
    bytes32 internal _paramsHash;
    string internal _ballotTypeId;
    bytes32 internal _configHash;
    Eligibility internal _eligibility;
    ConfigurationPayloads internal _storedConfiguration;
    Party[] internal _parties;
    uint8 internal _threshold;
    mapping(bytes32 leaf => uint16 index) internal _partyIndices;
    mapping(address account => bool registered) internal _sacs;
    mapping(address account => bool registered) internal _verifiers;

    // Published references use the same ABI encoding as their getter.
    bytes internal _encodedKeys;
    KeyPayloads internal _storedKeys;
    bool internal _keysPublished;

    uint16 internal _quorum;
    uint32 internal _minCounted;
    Deadlines internal _windows;

    function _requireOperator() internal view {
        if (msg.sender != _operator) revert IBulletinBoard.Unauthorized();
    }

    function _transition(IBulletinBoard.Phase next) internal {
        IBulletinBoard.Phase previous = _phase;
        _phase = next;
        emit IBulletinBoard.PhaseChanged(previous, next, "", BlobRef(0, 0, 0, ""), "");
    }

    function _checkBlob(BlobRef calldata data, bytes calldata payload) internal pure {
        bytes calldata uri = bytes(data.uri);
        if (data.strategy == OFFCHAIN) {
            if (payload.length != 0 || data.hash == 0 || uri.length <= 7 || bytes7(uri[:7]) != "ipfs://") {
                revert IBulletinBoard.InvalidBlob();
            }
        } else if (
            (data.strategy != CALLDATA && data.strategy != STORAGE) || uri.length != 0 || payload.length != data.size
                || keccak256(payload) != data.hash
        ) {
            revert IBulletinBoard.InvalidBlob();
        }
    }

    function _eventPayload(BlobRef calldata data, bytes calldata payload) internal pure returns (bytes calldata) {
        return data.strategy == CALLDATA ? payload : payload[:0];
    }
}

/// @notice Fixed setup code for a single board. Only the board's storage is authoritative.
contract BoardSetup is BoardState {
    address private immutable _board = msg.sender;

    /// @notice Called through the corresponding IBulletinBoard entry point.
    /// @dev [SM-01] [SM-16] [TD-02] [TD-03] [DF-07] The DSC identity is bound at deployment,
    /// and all three frozen groups are written here before the board enters Locked.
    function initialize(
        ElectionConfig calldata config,
        Party[] calldata parties,
        uint8 t,
        Eligibility calldata eligibilityData,
        ConfigurationPayloads calldata payloads
    ) external {
        if (address(this) != _board || msg.sender != config.dsc) revert IBulletinBoard.Unauthorized();
        if (_phase != IBulletinBoard.Phase.Uninitialized) revert IBulletinBoard.AlreadyInitialized();
        if (config.storageStrategy < CALLDATA || config.storageStrategy > OFFCHAIN) {
            revert IBulletinBoard.InvalidBlob();
        }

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
        _quorum = config.verifierPolicy.q;
        _minCounted = config.verifierPolicy.minCounted;
        _windows = config.deadlines;
        _paramsHash = config.ballotParams.hash;
        _ballotTypeId = config.ballotTypeId;
        _eligibility = eligibilityData;
        _configHash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t));
        emit IBulletinBoard.ConfigurationInitialized(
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
        _transition(IBulletinBoard.Phase.Locked);
    }

    function _freezeParties(Party[] calldata parties, uint8 t, address operator) private {
        uint256 count = parties.length;
        if (t < 2 || t > count || count >= BROADCAST || operator == address(0)) revert IBulletinBoard.InvalidParties();

        bytes32 operatorCredential = keccak256(abi.encodePacked(operator));
        for (uint256 i; i < count - 1; ++i) {
            Party calldata party = parties[i];
            bool p256 = party.kind == 1 && party.credential.length == 64;
            bool independentAddress =
                party.kind == 2 && party.credential.length == 20 && keccak256(party.credential) != operatorCredential;
            // Reject an invalid member or an operator credential presented through a SAC.
            // forge-lint: disable-next-item(require-revert-in-loop)
            if (party.leaf == 0 || _partyIndices[party.leaf] != 0 || !(p256 || independentAddress)) {
                revert IBulletinBoard.InvalidParties();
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
            revert IBulletinBoard.InvalidParties();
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
        if (config.verifierPolicy.minCounted == 0 || q < minQuorum || q > verifiers.length) {
            revert IBulletinBoard.InvalidVerifiers();
        }

        for (uint256 i; i < verifiers.length; ++i) {
            address verifier = verifiers[i];
            // The quorum counts distinct, usable verifier addresses.
            // forge-lint: disable-next-item(require-revert-in-loop)
            if (verifier == address(0) || verifier == config.coreOperator || _verifiers[verifier]) {
                revert IBulletinBoard.InvalidVerifiers();
            }
            _verifiers[verifier] = true;
        }
    }

    /// @notice Called through the corresponding IBulletinBoard entry point.
    function publishKeys(PublishedKeys calldata keys, KeyPayloads calldata payloads) external {
        _requireOperator();
        if (_phase != IBulletinBoard.Phase.Locked) revert IBulletinBoard.InvalidPhase();
        if (_keysPublished) revert IBulletinBoard.KeysAlreadyPublished();
        if (keys.vks.length != _parties.length || payloads.vks.length != keys.vks.length) {
            revert IBulletinBoard.InvalidVerificationKeyCount();
        }
        if (keys.evk.strategy != OFFCHAIN) revert IBulletinBoard.InvalidBlob();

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
        emit IBulletinBoard.KeysPublished(keys, eventBytes);
    }
}
