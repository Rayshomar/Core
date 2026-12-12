// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BulletinBoard} from "../src/BulletinBoard.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";

/// @notice Gas benchmarks for a first ballot, using nonzero payload bytes.
contract BulletinBoardSubmissionGasTest is BallotFixture {
    uint256 private constant ONE_BLOCK = 18_674;
    BulletinBoard private calldataBoard;
    BulletinBoard private storageBoard;

    function setUp() public override {
        super.setUp();
        calldataBoard = ballotBoard(1, LAST_COUNTS, 2, true);
        storageBoard = ballotBoard(2, LAST_COUNTS, 2, true);
    }

    function test_gasSubmitBallotCalldataOneBlock() public {
        measureAided(calldataBoard, ONE_BLOCK);
    }

    function test_gasSubmitBallotCalldataLimit() public {
        measureAided(calldataBoard, PROVISIONAL_LIMIT);
    }

    function test_gasSubmitBallotDirectCalldataOneBlock() public {
        measureDirect(calldataBoard, ONE_BLOCK);
    }

    function test_gasSubmitBallotDirectCalldataLimit() public {
        measureDirect(calldataBoard, PROVISIONAL_LIMIT);
    }

    function test_gasSubmitBallotStorageOneBlock() public {
        measureAided(storageBoard, ONE_BLOCK);
    }

    function test_gasSubmitBallotStorageLimit() public {
        measureAided(storageBoard, PROVISIONAL_LIMIT);
    }

    function test_gasSubmitBallotDirectStorageOneBlock() public {
        measureDirect(storageBoard, ONE_BLOCK);
    }

    function test_gasSubmitBallotDirectStorageLimit() public {
        measureDirect(storageBoard, PROVISIONAL_LIMIT);
    }

    function measureAided(BulletinBoard board, uint256 size) private {
        vm.pauseGasMetering();
        bytes memory data = nonzeroPayload(size);
        vm.prank(SAC);
        vm.resumeGasMetering();
        board.submitBallot(AIDED_LEAF, data);
    }

    function measureDirect(BulletinBoard board, uint256 size) private {
        vm.pauseGasMetering();
        bytes memory data = nonzeroPayload(size);
        bytes32[] memory proof = walletProof(VOTER);
        vm.prank(VOTER);
        vm.resumeGasMetering();
        board.submitBallotDirect(WEIGHT, proof, data);
    }

    function nonzeroPayload(uint256 size) private pure returns (bytes memory data) {
        data = new bytes(size);
        for (uint256 i; i < size; ++i) {
            data[i] = hex"a5";
        }
    }
}
