// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Safe} from "safe-contracts/Safe.sol";
import {SafeProxy} from "safe-contracts/proxies/SafeProxy.sol";
import {Enum} from "safe-contracts/common/Enum.sol";
import {EntryPoint} from "entrypoint-v08/core/EntryPoint.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IElectionDeployer, ElectionPlan} from "../src/interfaces/IElectionDeployer.sol";
import {IBulletinBoard} from "../src/interfaces/IBulletinBoard.sol";
import {ISharedAccount} from "../src/interfaces/ISharedAccount.sol";
import {Paymaster} from "../src/Paymaster.sol";
import {Test} from "forge-std/Test.sol";
import {DeploymentExample} from "./helpers/DeploymentExample.sol";

abstract contract DeploymentFixture is Test {
    address internal constant OPERATOR = address(0x200);
    Safe internal safe;
    IElectionDeployer internal module;
    IEntryPoint internal ep;
    address internal psc;
    address internal constant A = address(0x1010);
    address internal constant B = address(0x2020);
    uint256 internal constant LIMIT = 2 ether;
    bytes internal boardCode;
    bytes internal accountCode;
    bytes internal paymasterCode;

    function newModule() internal returns (IElectionDeployer) {
        return IElectionDeployer(
            vm.deployCode(
                "ElectionDeployer.sol:ElectionDeployer",
                abi.encode(safe, OPERATOR, ep, keccak256(boardCode), accountCode, paymasterCode)
            )
        );
    }

    function setupTreasury() internal {
        safe = Safe(payable(address(new SafeProxy(vm.deployCode("Safe.sol:Safe")))));
        address[] memory owners = new address[](2);
        owners[0] = A;
        owners[1] = B;
        safe.setup(owners, 2, address(0), "", address(0), address(0), 0, payable(address(0)));
        vm.deal(address(safe), 10 ether);
        ep = IEntryPoint(vm.deployCode("EntryPoint.sol:EntryPoint"));
        boardCode = vm.getCode("BulletinBoard.sol:BulletinBoard");
        accountCode = vm.getCode("SharedAccount.sol:SharedAccount");
        paymasterCode = vm.getCode("Paymaster.sol:Paymaster");
        module = newModule();
        execute(address(safe), 0, abi.encodeCall(safe.enableModule, (address(module))));
        address predicted = module.predictPaymaster();
        vm.prank(OPERATOR);
        psc = module.deployPaymaster(paymasterCode);
        assertEq(psc, predicted);
    }

    function execute(address target, uint256 value, bytes memory data) internal {
        bytes32 hash = safe.getTransactionHash(
            target, value, data, Enum.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce()
        );
        vm.prank(A);
        safe.approveHash(hash);
        bytes memory signatures =
            abi.encodePacked(uint256(uint160(A)), bytes32(0), uint8(1), uint256(uint160(B)), bytes32(0), uint8(1));
        vm.prank(B);
        assertTrue(
            safe.execTransaction(
                target, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures
            )
        );
    }

    function planFor(uint8 strategy) internal view returns (ElectionPlan memory p) {
        return DeploymentExample.plan(module, OPERATOR, strategy);
    }

    function approve(ElectionPlan memory p) internal {
        execute(
            address(module),
            0,
            abi.encodeCall(module.approveBudget, (p.config.electionRef, keccak256(abi.encode(p)), LIMIT))
        );
    }

    function deploy(ElectionPlan memory p, uint256 amount) internal returns (IBulletinBoard) {
        vm.prank(OPERATOR);
        return module.deployElection(p, amount, boardCode, accountCode);
    }
}

contract ElectionDeployerTest is DeploymentFixture {
    /// @notice BA-14: predicted CREATE2 addresses, one atomic activation, two boards sharing a SAC and a PSC.
    function test_deployerLifecycle() public {
        vm.skip(true); // pending #32
        setupTreasury();
        for (uint8 strategy = 1; strategy <= 3; ++strategy) {
            ElectionPlan memory p = planFor(strategy);
            address predicted = module.predictBoard(p.config.electionRef);
            assertEq(predicted.code.length, 0);
            approve(p);
            IBulletinBoard board = deploy(p, 1 ether);
            assertEq(address(board), predicted);
            assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Locked));
            assertEq(board.configuration().dsc, address(module));
            assertEq(ISharedAccount(p.config.sacs[0]).roots(predicted), p.eligibility.root);
            assertEq(Paymaster(psc).remaining(board), 1 ether);
            assertEq(ep.balanceOf(psc), uint256(strategy) * 1 ether);
            vm.expectRevert();
            deploy(p, 1 ether);
        }
        assertEq(address(safe).balance, 7 ether);
        execute(address(module), 0, abi.encodeCall(module.withdraw, (1 ether)));
        assertEq(address(safe).balance, 8 ether);
        assertEq(ep.balanceOf(psc), 2 ether);
    }

    /// @notice BA-14: no unapproved spend, code substitution, board substitution or operator withdrawal.
    function test_deployerRestrictions() public {
        vm.skip(true); // pending #32
        setupTreasury();
        ElectionPlan memory p = planFor(1);
        vm.expectRevert();
        deploy(p, 1);
        vm.startPrank(OPERATOR);
        vm.expectRevert();
        module.approveBudget(p.config.electionRef, keccak256(abi.encode(p)), LIMIT);
        vm.expectRevert();
        module.withdraw(1);
        vm.expectRevert();
        module.revokeOperator();
        vm.expectRevert();
        module.prepareAccount(0, hex"00");
        vm.stopPrank();
        approve(p);
        vm.expectRevert();
        module.deployElection(p, 1, boardCode, accountCode);
        vm.expectRevert();
        deploy(p, LIMIT + 1);
        vm.prank(OPERATOR);
        vm.expectRevert();
        module.deployElection(p, 1, hex"00", accountCode);
        vm.prank(OPERATOR);
        vm.expectRevert();
        module.deployElection(p, 1, boardCode, hex"00");
        p.eligibility.root = keccak256("changed");
        vm.expectRevert();
        deploy(p, LIMIT);
        p = planFor(1);
        p.config.sacs[0] = address(0x400);
        approve(p);
        vm.expectRevert();
        deploy(p, LIMIT);
        assertEq(address(safe).balance, 10 ether);
        assertEq(module.predictBoard(p.config.electionRef).code.length, 0);
    }

    /// @notice BA-14: failed Safe transfer rolls the entire batch back including CREATE2 and budget consumption.
    function test_deployerRollback() public {
        vm.skip(true); // pending #32
        setupTreasury();
        ElectionPlan memory p = planFor(1);
        approve(p);
        vm.deal(address(safe), 0);
        vm.expectRevert();
        deploy(p, LIMIT);
        assertEq(module.predictBoard(p.config.electionRef).code.length, 0);
        assertEq(p.config.sacs[0].code.length, 0);
        vm.deal(address(safe), LIMIT);
        deploy(p, LIMIT);
        assertEq(ep.balanceOf(psc), LIMIT);
    }

    /// @notice BA-14: only the multisig can replace the module or revoke the operator.
    function test_deployerReplacement() public {
        vm.skip(true); // pending #32
        setupTreasury();
        ElectionPlan memory p = planFor(1);
        approve(p);
        IElectionDeployer replacement = newModule();
        vm.prank(A);
        vm.expectRevert();
        safe.disableModule(address(1), address(module));
        execute(address(safe), 0, abi.encodeCall(safe.disableModule, (address(1), address(module))));
        execute(address(safe), 0, abi.encodeCall(safe.enableModule, (address(replacement))));
        vm.expectRevert();
        deploy(p, 1);
        vm.prank(OPERATOR);
        vm.expectRevert();
        module.prepareAccount(0, accountCode);
        module = replacement;
        vm.prank(OPERATOR);
        module.deployPaymaster(paymasterCode);
        p = planFor(2);
        approve(p);
        execute(address(module), 0, abi.encodeCall(module.revokeOperator, ()));
        vm.expectRevert();
        deploy(p, 1);
    }

    /// @notice BA-14: real EntryPoint stakes can be withdrawn only to the treasury, including a predeployed SAC.
    function test_deployerStake() public {
        vm.skip(true); // pending #32
        setupTreasury();
        vm.prank(OPERATOR);
        address account = module.prepareAccount(0, accountCode);
        assertEq(account, module.predictAccount(0));
        stakeAndRecover(account);
        stakeAndRecover(psc);
        assertEq(address(safe).balance, 10 ether);
    }

    function stakeAndRecover(address target) private {
        execute(address(module), 1 ether, abi.encodeCall(module.addStake, (target, 1 days)));
        assertTrue(EntryPoint(payable(address(ep))).getDepositInfo(target).staked);
        vm.prank(OPERATOR);
        vm.expectRevert();
        module.unlockStake(target);
        execute(address(module), 0, abi.encodeCall(module.unlockStake, (target)));
        vm.warp(block.timestamp + 1 days);
        execute(address(module), 0, abi.encodeCall(module.withdrawStake, (target)));
    }
}
