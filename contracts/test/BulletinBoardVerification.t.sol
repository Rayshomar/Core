// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BulletinBoard} from "../src/BulletinBoard.sol";
import {IBulletinBoard} from "../src/interfaces/IBulletinBoard.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";

contract BulletinBoardVerificationTest is BallotFixture {
    uint8 private constant VERIFIED = uint8(IBulletinBoard.BallotStatus.Verified);
    uint8 private constant REJECTED = uint8(IBulletinBoard.BallotStatus.Rejected);
    uint8 private constant SKIPPED = uint8(IBulletinBoard.BallotStatus.Skipped);

    /// @notice [SM-36] Only the operator can verify, and only in Open or Closed.
    function test_verificationCallerAndPhase() public {
        vm.skip(true); // pending #27
        BulletinBoard lockedBoard = ballotBoard(1, LAST_COUNTS, 2, false);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        finalize(lockedBoard, 0, IBulletinBoard.BallotStatus.Verified, 0);
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        submit(board, false, false);
        uint64[] memory indices = new uint64[](1);
        uint8[] memory statuses = new uint8[](1);
        uint64[] memory witnesses = new uint64[](1);
        statuses[0] = VERIFIED;
        vm.prank(SAC);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        board.postVerification(indices, statuses, witnesses);
        vm.prank(OPERATOR);
        board.cancel();
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 0);
    }

    /// @notice [SM-36] Stopping or closing voting still allows pending ballots to receive a final status.
    function test_verificationAfterStopAndClose() public {
        vm.skip(true); // pending #27
        BulletinBoard stopped = ballotBoard(1, SINGLE, 2, true);
        BulletinBoard closed = ballotBoard(1, SINGLE, 2, true);
        submit(stopped, false, false);
        submit(closed, true, false);
        vm.prank(OPERATOR);
        stopped.stop();
        vm.warp(END);
        vm.prank(OPERATOR);
        closed.close();
        finalize(stopped, 0, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(closed, 0, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
        assertEq(uint8(stopped.ballot(0).status), VERIFIED);
        assertEq(uint8(closed.ballot(0).status), REJECTED);
    }

    /// @notice [SM-36] Every final status is write-once, even when re-posting the same status.
    function test_finalStatusesAreImmutable() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 3, true);
        for (uint256 i; i < 3; ++i) {
            submit(board, false, false);
        }
        finalize(board, 0, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
        finalize(board, 2, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(board, 1, IBulletinBoard.BallotStatus.Skipped, 2);
        for (uint64 index; index < 3; ++index) {
            for (uint8 target; target <= SKIPPED; ++target) {
                vm.expectRevert(IBulletinBoard.FinalBallotStatus.selector);
                finalize(board, index, IBulletinBoard.BallotStatus(target), 0);
            }
        }
        assertEq(uint8(board.ballot(0).status), REJECTED);
        assertEq(uint8(board.ballot(1).status), SKIPPED);
        assertEq(uint8(board.ballot(2).status), VERIFIED);
    }

    /// @notice [SM-36] Mismatched lanes, unknown indices, pending and undefined targets are refused.
    function test_verificationRejectsInvalidInputs() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        submit(board, false, false);
        uint64[] memory indices = new uint64[](1);
        uint8[] memory statuses = new uint8[](1);
        uint64[] memory witnesses = new uint64[](1);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidVerificationBatch.selector);
        board.postVerification(indices, new uint8[](0), witnesses);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidVerificationBatch.selector);
        board.postVerification(indices, statuses, new uint64[](0));
        vm.expectRevert(IBulletinBoard.UnknownBallot.selector);
        finalize(board, 1, IBulletinBoard.BallotStatus.Verified, 0);
        vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
        finalize(board, 0, IBulletinBoard.BallotStatus.Pending, 0);
        vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 1);
        statuses[0] = SKIPPED + 1;
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
        board.postVerification(indices, statuses, witnesses);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Pending), 1);
    }

    /// @notice [SM-36] A failed update rolls back earlier updates in the same batch, including duplicates.
    function test_verificationBatchIsAtomic() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        submit(board, false, false);
        uint64[] memory indices = new uint64[](2);
        uint8[] memory statuses = new uint8[](2);
        uint64[] memory witnesses = new uint64[](2);
        statuses[0] = VERIFIED;
        statuses[1] = REJECTED;
        witnesses[1] = PROOF_REJECTED;
        indices[1] = 4;
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.UnknownBallot.selector);
        board.postVerification(indices, statuses, witnesses);
        indices[1] = 0;
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.FinalBallotStatus.selector);
        board.postVerification(indices, statuses, witnesses);
        assertEq(uint8(board.ballot(0).status), uint8(IBulletinBoard.BallotStatus.Pending));
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Pending), 1);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Verified), 0);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Rejected), 0);
    }

    /// @notice [SM-36] A skip requires last_counts and a newer verified witness of the same leaf.
    function test_skippedRejectsInvalidWitnesses() public {
        vm.skip(true); // pending #27
        BulletinBoard single = ballotBoard(1, SINGLE, 2, true);
        submit(single, false, false);
        vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
        finalize(single, 0, IBulletinBoard.BallotStatus.Skipped, 1);
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 4, true);
        submit(board, false, false); // 0, older verified
        submit(board, false, false); // 1, candidate for skip
        submit(board, false, true); // 2, verified for another leaf
        submit(board, false, false); // 3, pending
        submit(board, false, false); // 4, rejected for this leaf
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(board, 2, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(board, 4, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
        for (uint64 witness; witness <= 5; ++witness) {
            vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
            finalize(board, 1, IBulletinBoard.BallotStatus.Skipped, witness);
        }
        finalize(board, 3, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(board, 1, IBulletinBoard.BallotStatus.Skipped, 3);
        assertEq(uint8(board.ballot(1).status), SKIPPED);
    }

    /// @notice [SM-36] Batch order determines witness availability, and each entry emits its result.
    function test_verificationBatchCountsReasonsAndEvents() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 3, true);
        submit(board, false, false); // 0, will be skipped
        submit(board, false, false); // 1, witness for 0
        submit(board, true, false); // 2, rejected
        uint64[] memory indices = new uint64[](3);
        uint8[] memory statuses = new uint8[](3);
        uint64[] memory witnesses = new uint64[](3);
        indices[1] = 1;
        indices[2] = 2;
        statuses[0] = SKIPPED;
        statuses[1] = VERIFIED;
        statuses[2] = REJECTED;
        witnesses[0] = 1;
        witnesses[2] = PROOF_REJECTED;
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidBallotStatus.selector);
        board.postVerification(indices, statuses, witnesses);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Pending), 3);
        (indices[0], indices[1]) = (indices[1], indices[0]);
        (statuses[0], statuses[1]) = (statuses[1], statuses[0]);
        (witnesses[0], witnesses[1]) = (witnesses[1], witnesses[0]);
        vm.expectEmit(address(board));
        emit IBulletinBoard.BallotVerified(1, IBulletinBoard.BallotStatus.Verified, 0);
        vm.expectEmit(address(board));
        emit IBulletinBoard.BallotVerified(0, IBulletinBoard.BallotStatus.Skipped, 1);
        vm.expectEmit(address(board));
        emit IBulletinBoard.BallotVerified(2, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
        vm.prank(OPERATOR);
        board.postVerification(indices, statuses, witnesses);
        assertEq(board.ballotCount(), 3);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Pending), 0);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Verified), 1);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Rejected), 1);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Skipped), 1);
        assertEq(board.ballot(0).reason, 0);
        assertEq(board.ballot(1).reason, 0);
        assertEq(board.ballot(2).reason, PROOF_REJECTED);
    }
}
