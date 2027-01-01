// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Safe} from "safe-contracts/Safe.sol";
import {DeployTestnet} from "../script/Deploy.s.sol";
import {DeploymentFixture, ElectionPlan} from "./ElectionDeployer.t.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";

/// @notice Rehearse the testnet script against local contracts. No provider or real funds are used.
contract TestnetScriptTest is DeploymentFixture {
    function pin(string memory name, address target) private {
        vm.setEnv(name, vm.toString(target));
        vm.setEnv(string.concat(name, "_CODEHASH"), vm.toString(target.codehash));
    }

    function test_stagedDeployment() public {
        DeployTestnet script = new DeployTestnet();
        vm.chainId(31337);
        vm.expectRevert();
        script.run();
        vm.chainId(84532);
        vm.setEnv("VERIFIED_CHAIN_ID", "84532");
        pin("SAFE_SINGLETON", vm.deployCode("Safe.sol:Safe"));
        pin("SAFE_FACTORY", vm.deployCode("SafeProxyFactory.sol:SafeProxyFactory"));
        vm.setEnv("SAFE_OWNERS", string.concat(vm.toString(A), ",", vm.toString(B)));
        vm.setEnv("SAFE_THRESHOLD", "2");
        vm.setEnv("SAFE_SALT", "1");
        safe = Safe(payable(script.createSafe()));
        vm.deal(address(safe), LIMIT);
        ep = IEntryPoint(vm.deployCode("EntryPoint.sol:EntryPoint"));
        pin("ENTRY_POINT", address(ep));
        vm.setEnv("OPERATOR", vm.toString(OPERATOR));
        vm.setEnv("SAFE", vm.toString(address(safe)));
        module = script.run();
        execute(address(safe), 0, abi.encodeCall(safe.enableModule, (address(module))));
        vm.setEnv("DSC", vm.toString(address(module)));
        script.prepare();
        ElectionPlan memory p = planFor(3);
        vm.setEnv("PLAN", vm.toString(abi.encode(p)));
        vm.setEnv("BUDGET_WEI", vm.toString(LIMIT));
        script.preview();
        approve(p);
        script.deploy();
        assertEq(ep.balanceOf(module.predictPaymaster()), LIMIT);
        assertGt(module.predictBoard(p.config.electionRef).code.length, 0);
    }
}
