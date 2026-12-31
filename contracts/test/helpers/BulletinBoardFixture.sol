// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BulletinBoard} from "../../src/BulletinBoard.sol";
import {
    BlobRef,
    ConfigurationPayloads,
    ElectionConfig,
    Eligibility,
    KeyPayloads,
    Party,
    PublishedKeys
} from "../../src/interfaces/IBulletinBoard.sol";
import {WasmDigest} from "../../src/interfaces/ElectionConfig.sol";
import {EncodingVectorReader} from "./EncodingVectorReader.sol";

abstract contract BulletinBoardFixture is EncodingVectorReader {
    address internal constant DSC = address(0x100);
    address internal constant OPERATOR = address(0x200);
    address internal constant SAC = address(0x300);
    address internal constant OUTSIDER = address(0x400);
    bytes32 internal constant AUTHORITY = bytes32(uint256(1));
    bytes32 internal constant OTHER_AUTHORITY = bytes32(uint256(2));
    uint16 internal constant BROADCAST = type(uint16).max;
    uint64 internal constant END = 2000;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(1000);
    }

    function newBoard(address deployer) internal returns (BulletinBoard board) {
        vm.prank(deployer);
        board = new BulletinBoard();
    }

    function exampleConfig(uint8 strategy) internal pure returns (ElectionConfig memory config) {
        config.name = "BBSC conformance";
        config.startTime = 1000;
        config.endTime = END;
        config.ballotTypeId = "single_choice/v1";
        config.ballotParams = blob(strategy, "parameters");
        config.storageStrategy = strategy;
        config.backendId = "production-example/v1";
        config.coreOperator = OPERATOR;
        config.dsc = DSC;
        config.sacs = new address[](1);
        config.sacs[0] = SAC;
        config.verifierPolicy.verifiers = new address[](2);
        config.verifierPolicy.verifiers[0] = address(0x501);
        config.verifierPolicy.verifiers[1] = address(0x502);
        config.verifierPolicy.q = 2;
        config.verifierPolicy.minCounted = 1;
        config.wasmDigests = new WasmDigest[](0);
    }

    function exampleParties() internal pure returns (Party[] memory parties) {
        parties = new Party[](3);
        parties[0] = Party(AUTHORITY, 2, abi.encodePacked(address(0x601)));
        parties[1] = Party(OTHER_AUTHORITY, 2, abi.encodePacked(address(0x602)));
        parties[2] = Party(0, 2, abi.encodePacked(OPERATOR));
    }

    function exampleEligibility(uint8 strategy) internal pure returns (Eligibility memory) {
        return Eligibility(keccak256("root"), blob(strategy, "leaves"), blob(strategy, "registrations"), 5, 2);
    }

    function configPayloads(uint8 strategy) internal pure returns (ConfigurationPayloads memory payloads) {
        if (strategy != 3) return ConfigurationPayloads("parameters", "leaves", "registrations");
    }

    function blob(uint8 strategy, bytes memory payload) internal pure returns (BlobRef memory) {
        return BlobRef(strategy, keccak256(payload), uint64(payload.length), strategy == 3 ? "ipfs://bafytest" : "");
    }

    function initialize(BulletinBoard board, ElectionConfig memory config, Party[] memory parties, uint8 t) internal {
        vm.prank(config.dsc);
        board.initialize(
            config, parties, t, exampleEligibility(config.storageStrategy), configPayloads(config.storageStrategy)
        );
    }

    function locked(uint8 strategy) internal returns (BulletinBoard board) {
        board = newBoard(DSC);
        initialize(board, exampleConfig(strategy), exampleParties(), 2);
    }

    function keyInputs() internal pure returns (PublishedKeys memory keys, KeyPayloads memory payloads) {
        keys = PublishedKeys(blob(1, "ek"), blob(3, "evk"), blob(1, "crs"), new BlobRef[](3), keccak256("transcript"));
        payloads = KeyPayloads("ek", "crs", new bytes[](3));
        for (uint256 i; i < 3; ++i) {
            payloads.vks[i] = abi.encode(i);
            keys.vks[i] = blob(1, payloads.vks[i]);
        }
    }

    function publish(BulletinBoard board) internal {
        (PublishedKeys memory keys, KeyPayloads memory payloads) = keyInputs();
        vm.prank(OPERATOR);
        board.publishKeys(keys, payloads);
    }
}
