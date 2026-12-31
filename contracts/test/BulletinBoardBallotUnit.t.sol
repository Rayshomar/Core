// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BulletinBoard} from "../src/BulletinBoard.sol";
import {ElectionConfig, Eligibility, IBulletinBoard, PublishedKeys} from "../src/interfaces/IBulletinBoard.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";

contract BulletinBoardBallotUnitTest is BallotFixture {
    function test_boardFitsEip170AndUninitializedGettersReturnDefaults() public {
        BulletinBoard board = newBoard(DSC);
        assertLe(address(board).code.length, 24_576);

        ElectionConfig memory emptyConfig;
        Eligibility memory emptyEligibility;
        PublishedKeys memory emptyKeys;
        (PublishedKeys memory keys, bool published) = board.publishedKeys();
        assertEq(abi.encode(board.configuration()), abi.encode(emptyConfig));
        assertEq(abi.encode(board.eligibility()), abi.encode(emptyEligibility));
        assertEq(abi.encode(keys), abi.encode(emptyKeys));
        assertFalse(published);
    }

    /// @notice The fixed setup code only initializes the deploying board's storage.
    function test_setupRejectsStandaloneInitialization() public {
        BulletinBoard board = newBoard(DSC);
        address setup = vm.computeCreateAddress(address(board), 1);
        assertGt(setup.code.length, 0);
        assertLe(setup.code.length, 24_576);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        initialize(BulletinBoard(setup), exampleConfig(1), exampleParties(), 2);
        initialize(board, exampleConfig(1), exampleParties(), 2);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Locked));
    }

    /// @notice [BS-16] An unsupported policy cannot admit ballots through either route.
    function test_unsupportedPolicyFailsClosed() public {
        BulletinBoard board = ballotBoard(1, 0, 2, true);
        vm.expectRevert(IBulletinBoard.InvalidRevotePolicy.selector);
        submit(board, false, false);
        vm.expectRevert(IBulletinBoard.InvalidRevotePolicy.selector);
        submit(board, true, false);
    }
}
