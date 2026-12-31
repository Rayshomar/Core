// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BulletinBoard} from "../src/BulletinBoard.sol";
import {BlobRef, ElectionConfig, IBulletinBoard} from "../src/interfaces/IBulletinBoard.sol";
import {IFinishing} from "../src/interfaces/IFinishing.sol";
import {Deadlines} from "../src/interfaces/ElectionConfig.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";

contract BulletinBoardFinishingTest is BallotFixture {
    address constant V1 = address(0x501);
    address constant V2 = address(0x502);
    address constant V3 = address(0x503);
    BulletinBoard board;
    IFinishing finishing;
    bytes constant TALLY = "cipher tally";
    bytes constant SHARE = "share and proof";
    bytes constant RESULT = "plaintext result";

    function open(uint8 strategy, uint32 minimum, uint8 threshold) private {
        board = newBoard(DSC);
        finishing = IFinishing(address(board));
        ElectionConfig memory config = exampleConfig(strategy);
        config.revotePolicy = LAST_COUNTS;
        config.maxBallotsPerLeaf = 4;
        config.verifierPolicy.minCounted = minimum;
        config.verifierPolicy.verifiers = new address[](3);
        config.verifierPolicy.verifiers[0] = V1;
        config.verifierPolicy.verifiers[1] = V2;
        config.verifierPolicy.verifiers[2] = V3;
        config.deadlines = Deadlines(1, 10, 20, 30, 40);
        initialize(board, config, exampleParties(), threshold);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
    }

    function verified(bool other, uint64 index) private {
        submit(board, false, other);
        finalize(board, index, IBulletinBoard.BallotStatus.Verified, 0);
    }

    function stopVoting() private {
        vm.prank(OPERATOR);
        board.stop();
    }

    function post(uint64[] memory list) private {
        vm.prank(OPERATOR);
        finishing.postTally(list, blob(1, TALLY), TALLY);
    }

    function vote(address who) private {
        vm.prank(who);
        finishing.attestTally(keccak256(TALLY));
    }

    function contribute(address who, bytes32 member) private {
        vm.prank(who);
        finishing.postPartialDecryption(member, blob(1, SHARE), SHARE);
    }

    function attest(address who, bytes memory data) private {
        vm.prank(who);
        finishing.attestResult(keccak256(data));
    }

    function rejectFailure(string memory reason) private {
        vm.prank(OPERATOR);
        vm.expectRevert(IFinishing.InvalidFailure.selector);
        finishing.fail(reason);
    }

    function checkFailure(string memory reason) private {
        vm.prank(OUTSIDER);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        finishing.fail(reason);
        vm.expectEmit(true, true, false, true, address(board));
        emit IBulletinBoard.PhaseChanged(board.phase(), IBulletinBoard.Phase.Failed, reason, BlobRef(0, 0, 0, ""), "");
        vm.prank(OPERATOR);
        finishing.fail(reason);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Failed));
        assertEq(finishing.failureReason(), reason);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vote(V3);
    }

    function startTally(uint8 threshold) private {
        open(1, 1, threshold);
        verified(false, 0);
        stopVoting();
        post(new uint64[](1));
    }

    function window(uint8 threshold) private {
        startTally(threshold);
        vote(V1);
        vote(V2);
    }

    /// @notice [BS-19] [BS-24] A late close cannot extend verification or bypass a pending ballot.
    function test_verificationTimeout() public {
        vm.skip(true); // pending #28
        open(1, 1, 2);
        submit(board, false, false);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        post(new uint64[](0));
        vm.warp(2010);
        vm.prank(OPERATOR);
        board.close();
        vm.expectRevert(IFinishing.PendingBallots.selector);
        post(new uint64[](0));
        rejectFailure("verification_timeout");
        vm.warp(2011);
        vm.expectRevert(IFinishing.DeadlinePassed.selector);
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 0);
        rejectFailure("attestation_timeout");
        checkFailure("verification_timeout");
    }

    /// @notice [BS-19] [BS-24] [TD-05] [DF-05] Only the complete, ordered newest verified set can be posted.
    function test_countedListAndCommitment() public {
        vm.skip(true); // pending #28
        open(1, 2, 2);
        submit(board, false, false);
        verified(true, 1);
        verified(false, 2);
        submit(board, false, false);
        stopVoting();
        vm.warp(2010);
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 0);
        finalize(board, 3, IBulletinBoard.BallotStatus.Rejected, 1);
        vm.warp(2011);
        rejectFailure("verification_timeout");
        vm.expectRevert(IFinishing.InvalidCountedList.selector);
        post(new uint64[](1));
        uint64[] memory list = new uint64[](2);
        list[1] = 1;
        vm.expectRevert(IFinishing.InvalidCountedList.selector);
        post(list);
        list[0] = 1;
        vm.expectRevert(IFinishing.InvalidCountedList.selector);
        post(list);
        list[1] = 3;
        vm.expectRevert(IFinishing.InvalidCountedList.selector);
        post(list);
        list[1] = 2;
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        finishing.postTally(list, blob(1, TALLY), TALLY);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
        finishing.postTally(list, blob(1, TALLY), "wrong");
        vm.expectEmit(false, false, false, true, address(board));
        emit IFinishing.TallyPosted(blob(1, abi.encode(list)), blob(1, TALLY), abi.encode(list), TALLY, 2031);
        post(list);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Tallying));
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        post(list);
    }

    /// @notice [TD-04] [TD-05] [TD-17] Quorum cannot open an empty or undersized tally.
    function test_belowMinimum() public {
        vm.skip(true); // pending #28
        for (uint64 n; n < 2; ++n) {
            vm.warp(1000);
            open(1, 2, 2);
            if (n == 1) verified(false, 0);
            stopVoting();
            post(new uint64[](n));
            vote(V1);
            vote(V2);
            assertEq(finishing.tallyAttestationCount(), 2);
            vm.expectRevert(IFinishing.WindowNotOpen.selector);
            contribute(OPERATOR, 0);
            vm.expectRevert(IFinishing.WindowNotOpen.selector);
            attest(V1, RESULT);
            vm.warp(1020);
            rejectFailure("attestation_timeout");
            vm.warp(1021);
            checkFailure("attestation_timeout");
        }
    }

    /// @notice [TD-04] [TD-15] Unapproved, duplicate, late and mismatched votes never open the gate.
    function test_missingQuorum() public {
        vm.skip(true); // pending #28
        startTally(2);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vote(OPERATOR);
        vm.prank(V1);
        vm.expectRevert(IFinishing.WrongTally.selector);
        finishing.attestTally(keccak256("other"));
        vote(V1);
        vm.expectRevert(IFinishing.AlreadyAttested.selector);
        vote(V1);
        vm.expectRevert(IFinishing.WindowNotOpen.selector);
        contribute(OPERATOR, 0);
        vm.warp(1021);
        vm.expectRevert(IFinishing.DeadlinePassed.selector);
        vote(V2);
        rejectFailure("threshold_not_reached");
        checkFailure("attestation_timeout");
    }

    /// @notice [TD-04] [TD-11] [TD-12] [TD-13] [SM-21] [SM-32] [SM-33] [SM-34] One SAC can represent two distinct parties.
    function test_partyIdentityAndDeadlines() public {
        vm.skip(true); // pending #28
        startTally(3);
        vote(V1);
        vm.warp(1019);
        vm.expectEmit(false, false, false, true, address(board));
        emit IFinishing.DecryptionOpened(1049, 1089);
        vote(V2);
        vm.warp(1020);
        vote(V3);
        assertTrue(finishing.tallyAttested(V2));
        (uint256 verification, uint256 attestation, uint256 decrypt, uint256 results) = finishing.deadlines();
        assertEq(verification, 2010);
        assertEq(attestation, 1020);
        assertEq(decrypt, 1049);
        assertEq(results, 1089);
        vm.expectRevert(IFinishing.OperatorFirst.selector);
        contribute(SAC, AUTHORITY);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        contribute(SAC, 0);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        contribute(OPERATOR, AUTHORITY);
        vm.prank(OPERATOR);
        vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
        finishing.postPartialDecryption(0, blob(1, SHARE), "wrong");
        vm.expectEmit(true, true, false, true, address(board));
        emit IFinishing.PartialPosted(3, 0, blob(1, SHARE), SHARE);
        contribute(OPERATOR, 0);
        vm.expectRevert(IFinishing.DuplicatePartial.selector);
        contribute(OPERATOR, 0);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        contribute(OUTSIDER, AUTHORITY);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        contribute(SAC, AIDED_LEAF);
        contribute(SAC, AUTHORITY);
        vm.expectRevert(IFinishing.DuplicatePartial.selector);
        contribute(SAC, AUTHORITY);
        vm.warp(1049);
        contribute(SAC, OTHER_AUTHORITY);
        assertEq(finishing.partialCount(), 3);
        vm.warp(1050);
        rejectFailure("threshold_not_reached");
        rejectFailure("attestation_timeout");
    }

    /// @notice [SM-23] [SM-34] Missing parties permit only the threshold failure strictly after decryption.
    function test_missingPartials() public {
        vm.skip(true); // pending #28
        window(3);
        contribute(OPERATOR, 0);
        contribute(SAC, AUTHORITY);
        vm.warp(1030);
        rejectFailure("threshold_not_reached");
        vm.warp(1031);
        vm.expectRevert(IFinishing.DeadlinePassed.selector);
        contribute(SAC, OTHER_AUTHORITY);
        rejectFailure("invalid_partials");
        rejectFailure("wrong");
        checkFailure("threshold_not_reached");
    }

    /// @notice [TD-15] [SM-22] [SM-23] Findings cannot erase contributions. Votes cannot be pooled across hashes.
    function test_splitResult() public {
        vm.skip(true); // pending #28
        window(2);
        vm.prank(OPERATOR);
        vm.expectRevert(IFinishing.InvalidFinding.selector);
        finishing.postPartialVerification(1, true);
        contribute(OPERATOR, 0);
        contribute(SAC, AUTHORITY);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        finishing.postPartialVerification(1, false);
        vm.prank(OPERATOR);
        finishing.postPartialVerification(1, false);
        (,, uint8 finding) = finishing.partialDecryption(1);
        assertEq(finding, 2);
        assertEq(finishing.partialCount(), 2);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        attest(OUTSIDER, RESULT);
        attest(V1, RESULT);
        vm.expectRevert(IFinishing.AlreadyAttested.selector);
        attest(V1, "other");
        attest(V2, "other");
        vm.expectRevert(IFinishing.NotAttested.selector);
        finishing.postResult(RESULT);
        vm.warp(1070);
        rejectFailure("threshold_not_reached");
        rejectFailure("invalid_partials");
        vm.warp(1071);
        vm.expectRevert(IFinishing.DeadlinePassed.selector);
        attest(V3, RESULT);
        checkFailure("invalid_partials");
    }

    /// @notice [SM-22] [SM-23] [DF-27] A quorum blocks failure even if nobody has posted the result yet.
    function test_publicResultAfterDeadline() public {
        vm.skip(true); // pending #28
        window(2);
        contribute(OPERATOR, 0);
        contribute(SAC, AUTHORITY);
        attest(V1, RESULT);
        vm.warp(1070);
        attest(V2, RESULT);
        (bool voted, bytes32 digest) = finishing.resultAttestation(V2);
        assertTrue(voted);
        assertEq(digest, keccak256(RESULT));
        assertEq(finishing.resultAttestationCount(digest), 2);
        vm.warp(1071);
        rejectFailure("invalid_partials");
        vm.expectRevert(IFinishing.NotAttested.selector);
        finishing.postResult("wrong");
        vm.expectEmit(true, false, false, true, address(board));
        emit IFinishing.ResultPosted(digest, RESULT);
        vm.prank(OUTSIDER);
        finishing.postResult(RESULT);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Finished));
        (bytes memory data, bytes32 hash) = finishing.result();
        assertEq(data, RESULT);
        assertEq(hash, digest);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        finishing.postResult(RESULT);
    }

    /// @notice [DF-05] [DF-25] [DF-26] The counted list stays inline even when tally and partial use IPFS.
    function test_storageAndOffchain() public {
        vm.skip(true); // pending #28
        for (uint8 strategy = 2; strategy <= 3; ++strategy) {
            open(strategy, 1, 2);
            verified(false, 0);
            stopVoting();
            uint64[] memory list = new uint64[](1);
            vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
            post(list);
            bytes memory empty;
            vm.prank(OPERATOR);
            finishing.postTally(list, blob(strategy, TALLY), strategy == 2 ? TALLY : empty);
            (BlobRef memory counted, BlobRef memory cipher, bytes memory indices, bytes memory payload) =
                finishing.tally();
            assertEq(abi.encode(counted), abi.encode(blob(strategy == 2 ? 2 : 1, abi.encode(list))));
            assertEq(abi.encode(cipher), abi.encode(blob(strategy, TALLY)));
            assertEq(indices, strategy == 2 ? abi.encode(list) : empty);
            assertEq(payload, strategy == 2 ? TALLY : empty);
            vote(V1);
            vote(V2);
            vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
            contribute(OPERATOR, 0);
            vm.prank(OPERATOR);
            finishing.postPartialDecryption(0, blob(strategy, SHARE), strategy == 2 ? SHARE : empty);
            (BlobRef memory data, bytes memory share,) = finishing.partialDecryption(3);
            assertEq(abi.encode(data), abi.encode(blob(strategy, SHARE)));
            assertEq(share, strategy == 2 ? SHARE : empty);
        }
    }

    /// @notice [TD-05] [TD-17] A zero minimum must never let an empty election open decryption.
    function test_positiveMinimum() public {
        vm.skip(true); // pending #28
        board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        config.verifierPolicy.minCounted = 0;
        vm.expectRevert(IBulletinBoard.InvalidVerifiers.selector);
        initialize(board, config, exampleParties(), 2);
    }

    /// @notice [TD-04] [TD-05] Single counts a successful retry. The development quorum may be one.
    function test_singleRetry() public {
        vm.skip(true); // pending #28
        board = newBoard(DSC);
        finishing = IFinishing(address(board));
        ElectionConfig memory config = exampleConfig(1);
        config.revotePolicy = SINGLE;
        config.maxBallotsPerLeaf = 2;
        config.backendId = "insecure-dev/v1";
        config.verifierPolicy.q = 1;
        config.verifierPolicy.minCounted = 1;
        config.deadlines = Deadlines(1, 10, 20, 30, 40);
        initialize(board, config, exampleParties(), 2);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        submit(board, false, false);
        finalize(board, 0, IBulletinBoard.BallotStatus.Rejected, 1);
        verified(false, 1);
        stopVoting();
        uint64[] memory list = new uint64[](1);
        list[0] = 1;
        post(list);
        vote(V1);
        contribute(OPERATOR, 0);
        assertEq(finishing.partialCount(), 1);
    }
}
