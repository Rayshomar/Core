// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {stdJson} from "forge-std/StdJson.sol";
import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";
import {BulletinBoard} from "../src/BulletinBoard.sol";
import {BallotRecord, BlobRef, ElectionConfig, Eligibility, IBulletinBoard} from "../src/interfaces/IBulletinBoard.sol";
import {BulletinBoardFixture} from "./helpers/BulletinBoardFixture.sol";

abstract contract BallotFixture is BulletinBoardFixture {
    uint64 internal constant START = 1000;
    uint64 internal constant WEIGHT = 7;
    uint8 internal constant SINGLE = 1;
    uint8 internal constant LAST_COUNTS = 2;
    uint256 internal constant PROVISIONAL_LIMIT = 36_864;
    uint64 internal constant PROOF_REJECTED = 8;
    address internal constant VOTER = address(0x701);
    address internal constant OTHER_VOTER = address(0x702);
    bytes internal constant DATA = hex"010203";
    bytes32 internal constant AIDED_LEAF = keccak256("aided voter");
    bytes32 internal constant OTHER_AIDED_LEAF = keccak256("other aided voter");

    function walletLeaf(address wallet) internal pure returns (bytes32) {
        return leaf(1, 3, abi.encodePacked(wallet), WEIGHT);
    }

    function leaf(uint8 role, uint8 kind, bytes memory credential, uint64 weight) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(role, kind, credential, weight))));
    }

    function walletProof(address wallet) internal pure returns (bytes32[] memory proof) {
        proof = new bytes32[](1);
        proof[0] = walletLeaf(wallet == VOTER ? OTHER_VOTER : VOTER);
    }

    function ballotBoard(uint8 strategy, uint8 policy, uint16 cap, bool open) internal returns (BulletinBoard board) {
        bytes32 root = Hashes.commutativeKeccak256(walletLeaf(VOTER), walletLeaf(OTHER_VOTER));
        return boardForRoot(strategy, policy, cap, open, root);
    }

    function boardForRoot(uint8 strategy, uint8 policy, uint16 cap, bool open, bytes32 root)
        internal
        returns (BulletinBoard board)
    {
        board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(strategy);
        config.revotePolicy = policy;
        config.maxBallotsPerLeaf = cap;
        Eligibility memory eligibilityData = exampleEligibility(strategy);
        eligibilityData.root = root;
        vm.prank(DSC);
        board.initialize(config, exampleParties(), 2, eligibilityData, configPayloads(strategy));
        if (open) {
            publish(board);
            vm.prank(OPERATOR);
            board.unlock();
        }
    }

    function aided(BulletinBoard board, bytes32 voterLeaf, bytes memory data) internal {
        vm.prank(SAC);
        board.submitBallot(voterLeaf, data);
    }

    function direct(BulletinBoard board, address wallet, bytes memory data) internal {
        bytes32[] memory proof = walletProof(wallet);
        vm.prank(wallet);
        board.submitBallotDirect(WEIGHT, proof, data);
    }

    function submit(BulletinBoard board, bool selfPay, bool other) internal {
        if (selfPay) {
            direct(board, other ? OTHER_VOTER : VOTER, DATA);
        } else {
            aided(board, other ? OTHER_AIDED_LEAF : AIDED_LEAF, DATA);
        }
    }

    function finalize(BulletinBoard board, uint64 index, IBulletinBoard.BallotStatus status, uint64 witness) internal {
        uint64[] memory indices = new uint64[](1);
        uint8[] memory statuses = new uint8[](1);
        uint64[] memory witnesses = new uint64[](1);
        indices[0] = index;
        statuses[0] = uint8(status);
        witnesses[0] = witness;
        vm.prank(OPERATOR);
        board.postVerification(indices, statuses, witnesses);
    }
}

contract BulletinBoardBallotsTest is BallotFixture {
    using stdJson for string;

    /// @notice [BS-12] Only a registered SAC may call the aided path.
    function test_registeredSacOnly() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        vm.etch(SAC, hex"00");
        vm.etch(OUTSIDER, hex"00");
        address[4] memory senders = [VOTER, OPERATOR, DSC, OUTSIDER];
        for (uint256 i; i < senders.length; ++i) {
            vm.prank(senders[i]);
            vm.expectRevert(IBulletinBoard.Unauthorized.selector);
            board.submitBallot(AIDED_LEAF, DATA);
        }
        aided(board, AIDED_LEAF, DATA);
        assertEq(board.ballotCount(), 1);
    }

    /// @notice [BS-13] [SM-35] No configured authority leaf or Core's sentinel can submit via SAC.
    function test_partyLeavesRefused() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        bytes32[3] memory leaves = [AUTHORITY, OTHER_AUTHORITY, bytes32(0)];
        for (uint256 i; i < leaves.length; ++i) {
            vm.expectRevert(IBulletinBoard.PartyLeaf.selector);
            aided(board, leaves[i], DATA);
        }
        assertEq(board.ballotCount(), 0);
    }

    /// @notice [EL-10] A self-pay ballot records the exact wallet leaf from a shared tree vector.
    function test_directWalletProofMatchesSharedTree() public {
        vm.skip(true); // pending #27
        string memory vectors = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/merkle.json"));
        bytes memory walletBytes = vectors.readBytes(".trees[2].values[2].credential");
        address wallet = address(bytes20(walletBytes));
        uint64 weight = uint64(vectors.readUint(".trees[2].values[2].weight"));
        bytes32 root = vectors.readBytes32(".trees[2].root");
        bytes32 expected = vectors.readBytes32(".trees[2].leaves[2]");
        bytes32[] memory proof = vectors.readBytes32Array(".trees[2].proofs[2]");
        assertEq(leaf(1, 3, walletBytes, weight), expected);
        BulletinBoard board = boardForRoot(1, LAST_COUNTS, 2, true, root);
        vm.prank(wallet);
        board.submitBallotDirect(weight, proof, DATA);
        assertEq(board.ballot(0).leaf, expected);
    }

    /// @notice Eligibility §4: self-pay proofs bind weight, caller, voter role and EOA kind.
    function test_directRefusesWrongProofInputs() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        bytes32[] memory proof = walletProof(VOTER);
        vm.prank(VOTER);
        vm.expectRevert(IBulletinBoard.InvalidVoterProof.selector);
        board.submitBallotDirect(WEIGHT + 1, proof, DATA);
        vm.prank(OTHER_VOTER);
        vm.expectRevert(IBulletinBoard.InvalidVoterProof.selector);
        board.submitBallotDirect(WEIGHT, proof, DATA);
        proof[0] = keccak256("wrong sibling");
        vm.prank(VOTER);
        vm.expectRevert(IBulletinBoard.InvalidVoterProof.selector);
        board.submitBallotDirect(WEIGHT, proof, DATA);

        bytes memory wallet = abi.encodePacked(VOTER);
        bytes32[3] memory invalidLeaves =
            [leaf(2, 2, wallet, 0), leaf(1, 1, new bytes(64), WEIGHT), leaf(1, 2, wallet, WEIGHT)];
        for (uint256 i; i < invalidLeaves.length; ++i) {
            BulletinBoard ineligible = boardForRoot(1, LAST_COUNTS, 2, true, invalidLeaves[i]);
            bytes32[] memory empty = new bytes32[](0);
            vm.prank(VOTER);
            vm.expectRevert(IBulletinBoard.InvalidVoterProof.selector);
            ineligible.submitBallotDirect(WEIGHT, empty, DATA);
        }
    }

    /// @notice [BS-14] Both paths require Open and use the exact half-open voting window.
    function test_votingWindowOnBothPaths() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 3, false);
        bothPathsRevert(board, IBulletinBoard.InvalidPhase.selector);
        vm.warp(START - 1);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        bothPathsRevert(board, IBulletinBoard.VotingNotStarted.selector);

        vm.warp(START);
        submit(board, false, false);
        submit(board, true, false);
        vm.warp(END - 1);
        submit(board, false, false);
        submit(board, true, false);
        vm.warp(END);
        bothPathsRevert(board, IBulletinBoard.VotingEnded.selector);
        vm.warp(END + 1);
        bothPathsRevert(board, IBulletinBoard.VotingEnded.selector);
        assertEq(board.ballotCount(), 4);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Open));
    }

    /// @notice [BS-14] Cancellation from Open closes both paths immediately.
    function test_submissionsRefusedAfterCancel() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        vm.prank(OPERATOR);
        board.cancel();
        bothPathsRevert(board, IBulletinBoard.InvalidPhase.selector);
    }

    /// @notice [BS-15] [BS-23] Both paths have the same per-leaf cap and leave other leaves unaffected.
    function test_lastCountsCapOnBothPaths() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        for (uint256 i; i < 2; ++i) {
            submit(board, false, false);
            submit(board, true, false);
        }
        bothPathsRevert(board, IBulletinBoard.BallotCapReached.selector);
        submit(board, false, true);
        submit(board, true, true);
        assertEq(board.ballotCount(), 6);
    }

    /// @notice [BS-23] The cap follows the leaf across the entry points.
    function test_capSharedByBothEntryPoints() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 1, true);
        direct(board, VOTER, DATA);
        vm.expectRevert(IBulletinBoard.BallotCapReached.selector);
        aided(board, walletLeaf(VOTER), DATA);
        aided(board, walletLeaf(OTHER_VOTER), DATA);
        vm.expectRevert(IBulletinBoard.BallotCapReached.selector);
        direct(board, OTHER_VOTER, DATA);
    }

    /// @notice [BS-16] Under single, a pending ballot blocks another submission.
    function test_singleRefusesPendingPredecessor() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, SINGLE, 3, true);
        submit(board, false, false);
        submit(board, true, false);
        bothPathsRevert(board, IBulletinBoard.RevoteNotAllowed.selector);
    }

    /// @notice [BS-15] [BS-16] [BS-23] Under single both paths retry after rejection and count it toward the cap.
    function test_singleRejectedPredecessorsCountTowardCap() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, SINGLE, 3, true);
        for (uint64 i; i < 6; i += 2) {
            submit(board, false, false);
            submit(board, true, false);
            if (i == 2) bothPathsRevert(board, IBulletinBoard.RevoteNotAllowed.selector);
            finalize(board, i, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
            finalize(board, i + 1, IBulletinBoard.BallotStatus.Rejected, PROOF_REJECTED);
        }
        bothPathsRevert(board, IBulletinBoard.BallotCapReached.selector);
        submit(board, false, true);
        submit(board, true, true);
        assertEq(board.ballotCount(), 8);
    }

    /// @notice [BS-16] A verified predecessor blocks single but allows last_counts.
    function test_verifiedPredecessorsFollowPolicy() public {
        vm.skip(true); // pending #27
        BulletinBoard single = ballotBoard(1, SINGLE, 3, true);
        BulletinBoard lastCounts = ballotBoard(1, LAST_COUNTS, 3, true);
        submit(single, false, false);
        submit(single, true, false);
        submit(lastCounts, false, false);
        submit(lastCounts, true, false);
        for (uint64 i; i < 2; ++i) {
            finalize(single, i, IBulletinBoard.BallotStatus.Verified, 0);
            finalize(lastCounts, i, IBulletinBoard.BallotStatus.Verified, 0);
        }
        bothPathsRevert(single, IBulletinBoard.RevoteNotAllowed.selector);
        submit(lastCounts, false, false);
        submit(lastCounts, true, false);
        assertEq(lastCounts.ballotCount(), 4);
    }

    /// @notice [BS-22] All strategies share the provisional size limit, including its inclusive upper bound.
    function test_ballotSizeBoundaries() public {
        vm.skip(true); // pending #27
        // Sparse bytes check the length boundary here. Dense payload costs are measured separately.
        bytes memory atLimit = new bytes(PROVISIONAL_LIMIT);
        bytes memory overLimit = new bytes(PROVISIONAL_LIMIT + 1);
        for (uint8 strategy = 1; strategy <= 3; ++strategy) {
            BulletinBoard board = ballotBoard(strategy, LAST_COUNTS, 2, true);
            assertEq(board.MAX_BALLOT_BYTES(), PROVISIONAL_LIMIT);
            vm.expectRevert(IBulletinBoard.InvalidBallotSize.selector);
            aided(board, AIDED_LEAF, "");
            vm.expectRevert(IBulletinBoard.InvalidBallotSize.selector);
            direct(board, VOTER, overLimit);
            aided(board, AIDED_LEAF, atLimit);
            assertEq(board.ballot(0).size, PROVISIONAL_LIMIT);
        }
    }

    /// @notice [SM-09] Every strategy records the hash and makes the full bytes available on chain.
    function test_payloadRetrievableInEachStrategy() public {
        vm.skip(true); // pending #27
        bytes32 digest = keccak256(DATA);
        for (uint8 strategy = 1; strategy <= 3; ++strategy) {
            BulletinBoard board = ballotBoard(strategy, LAST_COUNTS, 2, true);
            vm.expectEmit(address(board));
            emit IBulletinBoard.BallotSubmitted(AIDED_LEAF, 0, digest, strategy == 2 ? bytes("") : DATA);
            aided(board, AIDED_LEAF, DATA);
            assertEq(board.ballot(0).payloadHash, digest);
            assertEq(board.ballot(0).size, DATA.length);
            assertEq(board.storedBallot(0), strategy == 2 ? DATA : bytes(""));
        }
    }

    /// @notice Contracts §2.1: ballot indices, per-leaf records and pending counts follow submission order.
    function test_recordsAndCounters() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 3, true);
        assertEq(board.ballotIndices(AIDED_LEAF).length, 0);
        assertEq(board.leafBallotCount(AIDED_LEAF), 0);
        vm.expectRevert(IBulletinBoard.UnknownBallot.selector);
        board.latestBallotIndex(AIDED_LEAF);
        vm.expectRevert(IBulletinBoard.UnknownBallot.selector);
        board.ballot(0);
        vm.expectRevert(IBulletinBoard.UnknownBallot.selector);
        board.storedBallot(0);
        vm.roll(701);
        submit(board, false, false);
        submit(board, true, false);
        vm.roll(703);
        submit(board, false, false);
        assertEq(board.ballotCount(), 3);
        assertEq(board.leafBallotCount(AIDED_LEAF), 2);
        assertEq(board.latestBallotIndex(AIDED_LEAF), 2);
        assertEq(board.latestBallotIndex(walletLeaf(VOTER)), 1);
        uint64[] memory indices = board.ballotIndices(AIDED_LEAF);
        assertEq(indices.length, 2);
        assertEq(indices[0], 0);
        assertEq(indices[1], 2);
        BallotRecord memory record = board.ballot(2);
        assertEq(record.leaf, AIDED_LEAF);
        assertEq(record.blockNumber, 703);
        assertEq(uint8(record.status), uint8(IBulletinBoard.BallotStatus.Pending));
        assertEq(record.reason, 0);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Pending), 3);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Verified), 0);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Rejected), 0);
        assertEq(board.ballotStatusCount(IBulletinBoard.BallotStatus.Skipped), 0);
    }

    /// @notice [BS-14] Only the operator can stop Open voting before its end.
    function test_stopClosesBothPaths() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        vm.prank(OUTSIDER);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        board.stop();
        expectClosedTransition(board);
        vm.prank(OPERATOR);
        board.stop();
        bothPathsRevert(board, IBulletinBoard.InvalidPhase.selector);
        transitionsRevertOutsideOpen(board);
    }

    /// @notice [BS-14] Only the operator can close voting at or after endTime, and stop is then unavailable.
    function test_closeClosesBothPathsAtOrAfterEnd() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, true);
        BulletinBoard late = ballotBoard(1, LAST_COUNTS, 2, true);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.VotingNotEnded.selector);
        board.close();
        vm.warp(END);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.VotingEnded.selector);
        board.stop();
        vm.prank(OUTSIDER);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        board.close();
        expectClosedTransition(board);
        vm.prank(OPERATOR);
        board.close();
        bothPathsRevert(board, IBulletinBoard.InvalidPhase.selector);
        transitionsRevertOutsideOpen(board);

        vm.warp(END + 1);
        vm.prank(OPERATOR);
        late.close();
        assertEq(uint8(late.phase()), uint8(IBulletinBoard.Phase.Closed));
    }

    /// @notice Contracts §2.2: a Locked or Cancelled board cannot stop or close.
    function test_timeTransitionsRequireOpen() public {
        vm.skip(true); // pending #27
        BulletinBoard board = ballotBoard(1, LAST_COUNTS, 2, false);
        transitionsRevertOutsideOpen(board);
        vm.prank(OPERATOR);
        board.cancel();
        transitionsRevertOutsideOpen(board);
    }

    function bothPathsRevert(BulletinBoard board, bytes4 errorSelector) internal {
        vm.expectRevert(errorSelector);
        submit(board, false, false);
        vm.expectRevert(errorSelector);
        submit(board, true, false);
    }

    function expectClosedTransition(BulletinBoard board) internal {
        vm.expectEmit(address(board));
        emit IBulletinBoard.PhaseChanged(
            IBulletinBoard.Phase.Open, IBulletinBoard.Phase.Closed, "", BlobRef(0, 0, 0, ""), ""
        );
    }

    function transitionsRevertOutsideOpen(BulletinBoard board) internal {
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        board.stop();
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        board.close();
    }
}
