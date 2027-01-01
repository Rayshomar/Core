// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {DeploymentFixture, ElectionPlan} from "./ElectionDeployer.t.sol";

/// @notice First deployment including a new SAC, activation and deposit, with a pre-existing staked PSC.
contract DeploymentGasTest is DeploymentFixture {
    function setUp() public {
        setupTreasury();
        execute(address(module), 1 ether, abi.encodeCall(module.addStake, (psc, 1 days)));
    }

    function test_gasDeployCalldata() public {
        measure(1);
    }

    function test_gasDeployStorage() public {
        measure(2);
    }

    function test_gasDeployOffchain() public {
        measure(3);
    }

    function measure(uint8 strategy) private {
        vm.pauseGasMetering();
        ElectionPlan memory p = planFor(strategy);
        approve(p);
        bytes memory creation = boardCode;
        bytes memory account = accountCode;
        vm.prank(OPERATOR);
        vm.resumeGasMetering();
        module.deployElection(p, LIMIT, creation, account);
    }
}
