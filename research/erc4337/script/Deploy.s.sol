// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script} from "forge-std/Script.sol";
import {EntryPoint as EntryPointV07} from "../vendor/v07/core/EntryPoint.sol";
import {EntryPoint as EntryPointV08} from "../vendor/v08/core/EntryPoint.sol";
import {EntryPoint as EntryPointV09} from "../vendor/v09/core/EntryPoint.sol";
import {ProtoBoard} from "../src/ProtoBoard.sol";
import {ProtoAccount} from "../src/ProtoAccount.sol";
import {ProtoPaymaster} from "../src/ProtoPaymaster.sol";

/// @notice Deploys a disposable fixture. Set ENTRYPOINT_ADDRESS for a public chain.
contract Deploy is Script {
    function run() external {
        uint256 privateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        uint256 version = vm.envUint("ENTRYPOINT_VERSION");
        address entryPoint = vm.envOr("ENTRYPOINT_ADDRESS", address(0));
        uint256 stake = vm.envOr("STAKE_WEI", uint256(0.01 ether));
        uint256 deposit = vm.envOr("DEPOSIT_WEI", uint256(1 ether));
        uint256 budget = vm.envOr("BUDGET_WEI", uint256(1 ether));
        uint48 validUntil = uint48(vm.envOr("VALID_UNTIL", block.timestamp + 7 days));

        vm.startBroadcast(privateKey);
        if (entryPoint == address(0)) {
            if (version == 7) entryPoint = address(new EntryPointV07());
            else if (version == 8) entryPoint = address(new EntryPointV08());
            else if (version == 9) entryPoint = address(new EntryPointV09());
            else revert("version 7, 8 or 9");
        }
        ProtoBoard board = new ProtoBoard(100);
        ProtoAccount account = new ProtoAccount(entryPoint, board, false);
        ProtoAccount unstakedAccount = new ProtoAccount(entryPoint, board, false);
        ProtoAccount fallbackAccount = new ProtoAccount(entryPoint, board, true);
        ProtoPaymaster paymaster = new ProtoPaymaster(entryPoint, board, validUntil, budget, false);
        ProtoPaymaster probePaymaster = new ProtoPaymaster(entryPoint, board, validUntil, budget, true);
        ProtoPaymaster unstakedPaymaster = new ProtoPaymaster(entryPoint, board, validUntil, budget, true);
        ProtoPaymaster expiredPaymaster = new ProtoPaymaster(entryPoint, board, 1, budget, false);
        ProtoPaymaster nearPaymaster =
            new ProtoPaymaster(entryPoint, board, uint48(block.timestamp + 120), budget, false);
        board.register(address(account), true);
        board.register(address(unstakedAccount), true);
        board.register(address(fallbackAccount), true);
        board.setOpen(true);
        account.addStake{value: stake}(1 days);
        fallbackAccount.addStake{value: stake}(1 days);
        paymaster.deposit{value: deposit}();
        paymaster.addStake{value: stake}(1 days);
        probePaymaster.deposit{value: deposit}();
        probePaymaster.addStake{value: stake}(1 days);
        unstakedPaymaster.deposit{value: deposit}();
        expiredPaymaster.deposit{value: deposit}();
        expiredPaymaster.addStake{value: stake}(1 days);
        nearPaymaster.deposit{value: deposit}();
        nearPaymaster.addStake{value: stake}(1 days);
        vm.stopBroadcast();

        string memory json = vm.serializeUint("deployment", "chainId", block.chainid);
        json = vm.serializeUint("deployment", "version", version);
        json = vm.serializeAddress("deployment", "entryPoint", entryPoint);
        json = vm.serializeAddress("deployment", "board", address(board));
        json = vm.serializeAddress("deployment", "account", address(account));
        json = vm.serializeAddress("deployment", "unstakedAccount", address(unstakedAccount));
        json = vm.serializeAddress("deployment", "fallbackAccount", address(fallbackAccount));
        json = vm.serializeAddress("deployment", "paymaster", address(paymaster));
        json = vm.serializeAddress("deployment", "probePaymaster", address(probePaymaster));
        json = vm.serializeAddress("deployment", "unstakedPaymaster", address(unstakedPaymaster));
        json = vm.serializeAddress("deployment", "expiredPaymaster", address(expiredPaymaster));
        json = vm.serializeAddress("deployment", "nearPaymaster", address(nearPaymaster));
        vm.writeJson(json, "results/deployment.json");
    }
}
