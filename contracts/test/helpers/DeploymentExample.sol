// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {ElectionPlan, IElectionDeployer} from "../../src/interfaces/IElectionDeployer.sol";
import {BlobRef, Party, Eligibility, ConfigurationPayloads} from "../../src/interfaces/IBulletinBoard.sol";
import {Deadlines, VerifierPolicy} from "../../src/interfaces/ElectionConfig.sol";

/// @dev Synthetic configuration for local deployment tests only.
library DeploymentExample {
    function plan(IElectionDeployer module, address operator, uint8 strategy)
        internal
        view
        returns (ElectionPlan memory p)
    {
        p.config.electionRef = keccak256(abi.encode(strategy));
        p.config.dsc = address(module);
        p.config.coreOperator = operator;
        p.config.startTime = 1000;
        p.config.endTime = 2000;
        p.config.storageStrategy = strategy;
        p.config.ballotTypeId = "single_choice/v1";
        p.config.ballotParams = blob(strategy, "params");
        p.config.backendId = "deployment-fixture/v1";
        p.config.revotePolicy = 1;
        p.config.maxBallotsPerLeaf = 10;
        p.config.deadlines = Deadlines(600, 600, 600, 600, 600);
        address[] memory verifiers = new address[](2);
        verifiers[0] = address(0x501);
        verifiers[1] = address(0x502);
        p.config.verifierPolicy = VerifierPolicy(verifiers, 2, 1);
        p.accountSalts = new bytes32[](1);
        p.config.sacs = new address[](1);
        p.config.sacs[0] = module.predictAccount(0);
        p.parties = new Party[](2);
        p.parties[0] = Party(keccak256("party"), 2, abi.encodePacked(address(0x601)));
        p.parties[1] = Party(0, 2, abi.encodePacked(operator));
        p.threshold = 2;
        p.eligibility = Eligibility(keccak256("root"), blob(strategy, "leaves"), blob(strategy, "stats"), 1, 1);
        if (strategy != 3) p.payloads = ConfigurationPayloads("params", "leaves", "stats");
        p.messagesPerParty = 3;
    }

    function blob(uint8 strategy, bytes memory data) private pure returns (BlobRef memory) {
        return BlobRef(strategy, keccak256(data), uint64(data.length), strategy == 3 ? "ipfs://fixture" : "");
    }
}
