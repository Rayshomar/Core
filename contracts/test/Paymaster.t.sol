// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IEntryPoint, IPaymaster, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {EntryPoint} from "entrypoint-v08/core/EntryPoint.sol";
import {BulletinBoard} from "../src/BulletinBoard.sol";
import {IBulletinBoard, ElectionConfig, Eligibility} from "../src/interfaces/IBulletinBoard.sol";
import {Deadlines} from "../src/interfaces/ElectionConfig.sol";
import {IFinishing} from "../src/interfaces/IFinishing.sol";
import {ISharedAccount} from "../src/interfaces/ISharedAccount.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";
import {ITestEntryPoint} from "./SharedAccount.t.sol";

interface ISponsor is IPaymaster {
    function activate(IBulletinBoard board, uint256 budget, uint32 messages) external;
    function openRound(IBulletinBoard board, uint16 round) external;
    function remaining(IBulletinBoard board) external view returns (uint256);
    function sponsored(IBulletinBoard board, bytes32 leaf) external view returns (uint256);
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function addStake(uint32 delay) external payable;
    function unlockStake() external;
    function withdrawStake() external;
}

contract PaymasterTest is BallotFixture {
    ISponsor psc;
    ITestEntryPoint ep;
    ISharedAccount sac;
    BulletinBoard board;
    bytes32 voter;
    uint256 constant KEY = 0x789;
    uint256 constant BUDGET = 1 ether;

    function setupSponsor(uint8 policy) private {
        ep = ITestEntryPoint(address(new EntryPoint()));
        psc = ISponsor(vm.deployCode("Paymaster.sol:Paymaster", abi.encode(DSC, ep)));
        sac = ISharedAccount(vm.deployCode("SharedAccount.sol:SharedAccount", abi.encode(DSC, ep)));
        board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        config.sacs[0] = address(sac);
        config.revotePolicy = policy;
        config.maxBallotsPerLeaf = 2;
        config.deadlines = Deadlines(60, 10, 20, 30, 40);
        voter = leaf(1, 2, abi.encodePacked(vm.addr(KEY)), WEIGHT);
        Eligibility memory elig = exampleEligibility(1);
        elig.root = voter;
        vm.deal(DSC, 5 ether);
        vm.startPrank(DSC);
        board.initialize(config, exampleParties(), 2, elig, configPayloads(1));
        sac.register(board);
        psc.addStake{value: 1 ether}(1 days);
        psc.deposit{value: BUDGET}();
        psc.activate(board, BUDGET, 2);
        vm.stopPrank();
    }

    function open() private {
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
    }

    function operation(bytes memory payload) private view returns (PackedUserOperation memory op) {
        op.sender = address(sac);
        op.callData = abi.encodeCall(sac.execute, (address(board), payload));
        op.paymasterAndData = abi.encodePacked(address(psc), uint128(300_000), uint128(60_000));
    }

    function ballot(bytes32 who) private view returns (PackedUserOperation memory) {
        return operation(abi.encodeCall(board.submitBallot, (who, DATA)));
    }

    function validate(PackedUserOperation memory op, uint256 cost) private returns (bytes memory, uint256) {
        vm.prank(address(ep));
        return psc.validatePaymasterUserOp(op, bytes32(0), cost);
    }

    function reject(PackedUserOperation memory op) private {
        vm.expectRevert();
        validate(op, 1);
    }

    function settle(bytes memory context, uint256 actual) private {
        vm.prank(address(ep));
        psc.postOp(IPaymaster.PostOpMode.opReverted, context, actual, 0);
    }

    /// @notice [BS-07] [BS-08] [BS-10] Only DSC controls budgets, stake and deposit. Only EntryPoint can charge.
    function test_sponsorAccess() public {
        vm.skip(true); // pending #31
        setupSponsor(SINGLE);
        vm.expectRevert();
        psc.activate(board, BUDGET, 2);
        vm.prank(DSC);
        vm.expectRevert();
        psc.activate(board, BUDGET, 2);
        vm.expectRevert();
        psc.withdraw(1);
        vm.expectRevert();
        psc.unlockStake();
        vm.expectRevert();
        psc.withdrawStake();
        vm.expectRevert();
        psc.addStake(1);
        open();
        PackedUserOperation memory op = ballot(voter);
        vm.expectRevert();
        psc.validatePaymasterUserOp(op, bytes32(0), 1);
        (bytes memory context,) = validate(op, 1);
        vm.expectRevert();
        psc.postOp(IPaymaster.PostOpMode.opSucceeded, context, 1, 0);
        op = ballot(OTHER_AIDED_LEAF);
        op.sender = OUTSIDER;
        reject(op);
        op = ballot(OTHER_AIDED_LEAF);
        op.callData =
            abi.encodeCall(sac.execute, (OUTSIDER, abi.encodeCall(board.submitBallot, (OTHER_AIDED_LEAF, DATA))));
        reject(op);
        reject(operation(abi.encodeCall(board.cancel, ())));
        op = ballot(OTHER_AIDED_LEAF);
        op.paymasterAndData = abi.encodePacked(address(psc), uint128(300_000), uint128(1));
        reject(op);
        vm.startPrank(DSC);
        psc.withdraw(BUDGET);
        assertEq(ep.balanceOf(address(psc)), 0);
        psc.unlockStake();
        vm.warp(START + 1 days);
        psc.withdrawStake();
        assertEq(DSC.balance, 5 ether);
        vm.stopPrank();
    }

    /// @notice [BS-09] [BS-11] [BS-23] Reject wrong phase, party, empty ballot and single pending or verified.
    function test_sponsorSingle() public {
        vm.skip(true); // pending #31
        setupSponsor(SINGLE);
        reject(ballot(voter));
        open();
        reject(ballot(AUTHORITY));
        reject(operation(abi.encodeCall(board.submitBallot, (voter, ""))));
        (bytes memory context, uint256 window) = validate(ballot(voter), 10);
        assertEq(window, (uint256(END - 1) << 160) | (uint256(START - 1) << 208));
        reject(ballot(voter));
        settle(context, 7);
        vm.prank(address(sac));
        board.submitBallot(voter, DATA);
        reject(ballot(voter));
        finalize(board, 0, IBulletinBoard.BallotStatus.Rejected, 0);
        validate(ballot(voter), 1);
        vm.prank(address(sac));
        board.submitBallot(OTHER_AIDED_LEAF, DATA);
        finalize(board, 1, IBulletinBoard.BallotStatus.Verified, 0);
        reject(ballot(OTHER_AIDED_LEAF));
        vm.prank(OPERATOR);
        board.stop();
        reject(ballot(keccak256("unused")));
    }

    /// @notice [BS-10] [BS-11] [BS-23] Reserve before execution, refund unused gas on failure, count each attempt.
    function test_sponsorReservations() public {
        vm.skip(true); // pending #31
        setupSponsor(LAST_COUNTS);
        open();
        (bytes memory context,) = validate(ballot(voter), BUDGET);
        assertEq(psc.remaining(board), 0);
        reject(ballot(OTHER_AIDED_LEAF));
        settle(context, 12);
        assertEq(psc.remaining(board), BUDGET - 12);
        validate(ballot(voter), 10);
        reject(ballot(voter));
        assertEq(psc.sponsored(board, voter), 2);
        validate(ballot(OTHER_AIDED_LEAF), 1);
        vm.startPrank(address(sac));
        board.submitBallot(AIDED_LEAF, DATA);
        board.submitBallot(AIDED_LEAF, DATA);
        vm.stopPrank();
        reject(ballot(AIDED_LEAF));
    }

    /// @notice [BS-10] v0.8 reports cost before settlement. Bound the allowance and never charge above prefund.
    function test_sponsorSettlement() public {
        vm.skip(true); // pending #31
        setupSponsor(LAST_COUNTS);
        open();
        (bytes memory first,) = validate(ballot(voter), 1_000_000);
        (bytes memory second,) = validate(ballot(voter), 100);
        vm.startPrank(address(ep));
        psc.postOp(IPaymaster.PostOpMode.opSucceeded, first, 300, 2);
        psc.postOp(IPaymaster.PostOpMode.opReverted, second, 90, 2);
        vm.stopPrank();
        assertEq(psc.remaining(board), BUDGET - 300 - 2 * (60_000 + 10_000) - 100);
    }

    function dkg(bytes32 who, uint16 round, uint16 to) private view returns (PackedUserOperation memory) {
        return operation(abi.encodeCall(board.postDkgMessage, (who, round, to, blob(1, DATA), DATA)));
    }

    function share(bytes32 who) private view returns (PackedUserOperation memory) {
        return operation(abi.encodeCall(IFinishing.postPartialDecryption, (who, blob(1, DATA), DATA)));
    }

    /// @notice [BS-09] [BS-11] [BS-23] Current DKG round, two retries, a reserved partial and operator first.
    function test_sponsorAuthority() public {
        vm.skip(true); // pending #31
        setupSponsor(SINGLE);
        reject(dkg(AUTHORITY, 0, BROADCAST));
        vm.expectRevert();
        psc.openRound(board, 0);
        vm.prank(OPERATOR);
        psc.openRound(board, 0);
        reject(dkg(voter, 0, BROADCAST));
        reject(dkg(AUTHORITY, 0, 4));
        reject(dkg(AUTHORITY, 1, BROADCAST));
        for (uint256 i; i < 4; ++i) {
            (, uint256 window) = validate(dkg(AUTHORITY, 0, BROADCAST), 1);
            assertEq(uint48(window >> 160), START + 60);
        }
        reject(dkg(AUTHORITY, 0, BROADCAST));
        vm.prank(OPERATOR);
        psc.openRound(board, 1);
        reject(dkg(OTHER_AUTHORITY, 0, BROADCAST));
        validate(dkg(OTHER_AUTHORITY, 1, BROADCAST), 1);
        publish(board);
        reject(dkg(OTHER_AUTHORITY, 1, BROADCAST));
        vm.prank(OPERATOR);
        board.unlock();
        vm.prank(address(sac));
        board.submitBallot(voter, DATA);
        finalize(board, 0, IBulletinBoard.BallotStatus.Verified, 0);
        vm.startPrank(OPERATOR);
        board.stop();
        board.postTally(new uint64[](1), blob(1, DATA), DATA);
        vm.stopPrank();
        reject(share(AUTHORITY));
        vm.prank(address(0x501));
        board.attestTally(keccak256(DATA));
        vm.prank(address(0x502));
        board.attestTally(keccak256(DATA));
        reject(share(AUTHORITY));
        vm.prank(OPERATOR);
        board.postPartialDecryption(0, blob(1, DATA), DATA);
        reject(share(bytes32(0)));
        (, uint256 deadline) = validate(share(AUTHORITY), 1);
        assertEq(uint48(deadline >> 160), START + 30);
        assertEq(psc.sponsored(board, AUTHORITY), 5);
        vm.prank(address(sac));
        board.postPartialDecryption(OTHER_AUTHORITY, blob(1, DATA), DATA);
        reject(share(OTHER_AUTHORITY));
    }

    /// @notice [BS-07] [BS-08] [BS-09] [BS-10] [BS-11] Signed EntryPoint v0.8 ballot uses the PSC deposit.
    function test_sponsorHandleOps() public {
        vm.skip(true); // pending #31
        setupSponsor(SINGLE);
        open();
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        PackedUserOperation memory op = ballot(voter);
        op.nonce = ep.getNonce(op.sender, uint192(uint256(keccak256(abi.encode(voter)))));
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 500_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, ep.getUserOpHash(op));
        op.signature =
            abi.encode(1, 2, abi.encodePacked(vm.addr(KEY)), WEIGHT, new bytes32[](0), abi.encodePacked(r, s, v));
        ops[0] = op;
        vm.warp(END);
        vm.expectRevert();
        ep.handleOps(ops, payable(OUTSIDER));
        vm.warp(START);
        ep.handleOps(ops, payable(OUTSIDER));
        assertEq(board.leafBallotCount(voter), 1);
        assertEq(psc.sponsored(board, voter), 1);
        assertLt(ep.balanceOf(address(psc)), BUDGET);
        assertLt(psc.remaining(board), BUDGET);
        assertLe(psc.remaining(board), ep.balanceOf(address(psc)));
    }
}
