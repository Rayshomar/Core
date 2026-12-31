// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {BulletinBoard} from "../src/BulletinBoard.sol";
import {
    BlobRef,
    ConfigurationPayloads,
    ElectionConfig,
    Eligibility,
    IBulletinBoard,
    Party
} from "../src/interfaces/IBulletinBoard.sol";

contract BulletinBoardUnitTest is Test {
    /// @notice [SM-32] The authority route cannot use the Core operator's signing address.
    function test_initializeRejectsOperatorSigningAddressAsAuthority() public {
        address operator = address(0x100);
        BulletinBoard board = new BulletinBoard();
        ElectionConfig memory config;
        config.dsc = address(this);
        config.coreOperator = operator;
        config.storageStrategy = 1;
        config.ballotParams = BlobRef(1, keccak256(""), 0, "");
        config.verifierPolicy.verifiers = new address[](2);
        config.verifierPolicy.verifiers[0] = address(0x101);
        config.verifierPolicy.verifiers[1] = address(0x102);
        config.verifierPolicy.q = 2;
        config.verifierPolicy.minCounted = 1;
        Party[] memory parties = new Party[](2);
        parties[0] = Party(keccak256("authority"), 2, abi.encodePacked(operator));
        parties[1] = Party(0, 2, abi.encodePacked(operator));
        Eligibility memory eligibility =
            Eligibility(keccak256("root"), BlobRef(1, keccak256(""), 0, ""), BlobRef(1, keccak256(""), 0, ""), 1, 1);
        ConfigurationPayloads memory payloads;

        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        board.initialize(config, parties, 2, eligibility, payloads);

        parties[0].credential = abi.encodePacked(address(0x103));
        board.initialize(config, parties, 2, eligibility, payloads);
        assertEq(board.partyIndex(parties[0].leaf), 1);
    }
}
