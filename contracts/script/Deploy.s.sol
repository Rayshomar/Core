// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script, console2} from "forge-std/Script.sol";
import {Safe} from "safe-contracts/Safe.sol";
import {SafeProxyFactory} from "safe-contracts/proxies/SafeProxyFactory.sol";
import {Enum} from "safe-contracts/common/Enum.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IElectionDeployer, ElectionPlan} from "../src/interfaces/IElectionDeployer.sol";
import {IBulletinBoard} from "../src/interfaces/IBulletinBoard.sol";
import {DeploymentExample} from "../test/helpers/DeploymentExample.sol";

abstract contract Deployment is Script {
    function accountCode() internal view returns (bytes memory) {
        return vm.getCode(
            vm.envOr("SOLIDITY_P256", false)
                ? "SharedAccount.sol:SolidityP256Account"
                : "SharedAccount.sol:SharedAccount"
        );
    }

    function boardCode() internal view returns (bytes memory) {
        return vm.getCode("BulletinBoard.sol:BulletinBoard");
    }

    function paymasterCode() internal view returns (bytes memory) {
        return vm.getCode("Paymaster.sol:Paymaster");
    }

    function deployModule(address treasury, address operator, address ep) internal returns (IElectionDeployer module) {
        bytes memory args = abi.encode(treasury, operator, ep, keccak256(boardCode()), accountCode(), paymasterCode());
        module = IElectionDeployer(deployCode("ElectionDeployer.sol:ElectionDeployer", args));
        console2.log("EntryPoint", ep);
        console2.log("Safe", treasury);
        console2.log("DSC", address(module));
        console2.log("PSC", module.predictPaymaster());
        console2.log("SAC (salt zero)", module.predictAccount(0));
    }
}

/// @notice Local smoke deployment. Uses three unlocked Anvil accounts and no private keys.
contract DeployAnvil is Deployment {
    Safe private treasury;
    address private first;
    address private second;

    function run(address a, address b, address operator) external {
        require(block.chainid == 31337 && operator != a && operator != b, "local accounts only");
        (first, second) = a < b ? (a, b) : (b, a);
        address[] memory owners = new address[](2);
        owners[0] = first;
        owners[1] = second;
        bytes memory init =
            abi.encodeCall(Safe.setup, (owners, 2, address(0), "", address(0), address(0), 0, payable(address(0))));
        vm.startBroadcast(operator);
        address ep = deployCode("EntryPoint.sol:EntryPoint");
        address singleton = deployCode("Safe.sol:Safe");
        SafeProxyFactory factory = new SafeProxyFactory();
        treasury = Safe(payable(address(factory.createProxyWithNonce(singleton, init, 0))));
        IElectionDeployer module = deployModule(address(treasury), operator, ep);
        vm.stopBroadcast();
        vm.broadcast(first);
        (bool funded,) = payable(address(treasury)).call{value: 4 ether}("");
        require(funded, "Safe funding failed");
        execute(address(treasury), 0, abi.encodeCall(treasury.enableModule, (address(module))));
        vm.broadcast(operator);
        address psc = module.deployPaymaster(paymasterCode());
        execute(address(module), 1 ether, abi.encodeCall(module.addStake, (psc, 1 days)));
        ElectionPlan memory p = DeploymentExample.plan(module, operator, 1);
        p.config.startTime = uint64(block.timestamp + 1 days);
        p.config.endTime = p.config.startTime + 1 days;
        execute(
            address(module),
            0,
            abi.encodeCall(module.approveBudget, (p.config.electionRef, keccak256(abi.encode(p)), 1 ether))
        );
        vm.broadcast(operator);
        IBulletinBoard board = module.deployElection(p, 1 ether, boardCode(), accountCode());
        execute(address(module), 1 ether, abi.encodeCall(module.addStake, (p.config.sacs[0], 1 days)));
        require(
            address(board) == module.predictBoard(p.config.electionRef) && IEntryPoint(ep).balanceOf(psc) == 1 ether
        );
        console2.log("BBSC", address(board));
    }

    function execute(address target, uint256 value, bytes memory data) private {
        bytes32 hash = treasury.getTransactionHash(
            target, value, data, Enum.Operation.Call, 0, 0, 0, address(0), address(0), treasury.nonce()
        );
        vm.broadcast(first);
        treasury.approveHash(hash);
        bytes memory signatures = abi.encodePacked(
            uint256(uint160(first)), bytes32(0), uint8(1), uint256(uint160(second)), bytes32(0), uint8(1)
        );
        vm.broadcast(second);
        require(
            treasury.execTransaction(
                target, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures
            )
        );
    }
}

/// @notice Staged testnet deployment with a new or existing Safe and verified v0.8 EntryPoint.
/// @dev Print enablement and budget calldata for the owners to review through their Safe.
contract DeployTestnet is Deployment {
    modifier checkedNetwork() {
        require(
            (block.chainid == 84532 || block.chainid == 11155420) && vm.envUint("VERIFIED_CHAIN_ID") == block.chainid,
            "verify target first"
        );
        _;
    }

    /// @notice Optional first step using the target's verified Safe singleton and proxy factory.
    function createSafe() external checkedNetwork returns (address treasury) {
        address singleton = vm.envAddress("SAFE_SINGLETON");
        SafeProxyFactory factory = SafeProxyFactory(vm.envAddress("SAFE_FACTORY"));
        address[] memory owners = vm.envAddress("SAFE_OWNERS", ",");
        uint256 threshold = vm.envUint("SAFE_THRESHOLD");
        require(threshold >= 2 && threshold <= owners.length);
        require(singleton.code.length > 0 && singleton.codehash == vm.envBytes32("SAFE_SINGLETON_CODEHASH"));
        require(address(factory).code.length > 0 && address(factory).codehash == vm.envBytes32("SAFE_FACTORY_CODEHASH"));
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, threshold, address(0), "", address(0), address(0), 0, payable(address(0)))
        );
        uint256 salt = vm.envUint("SAFE_SALT");
        vm.broadcast();
        treasury = address(factory.createProxyWithNonce(singleton, init, salt));
        console2.log("Safe", treasury);
    }

    function run() external checkedNetwork returns (IElectionDeployer module) {
        address treasury = vm.envAddress("SAFE");
        address ep = vm.envAddress("ENTRY_POINT");
        require(ep.code.length != 0 && ep.codehash == vm.envBytes32("ENTRY_POINT_CODEHASH"));
        require(Safe(payable(treasury)).getThreshold() >= 2);
        vm.startBroadcast();
        module = deployModule(treasury, vm.envAddress("OPERATOR"), ep);
        vm.stopBroadcast();
        console2.log("Safe call to itself");
        console2.logBytes(abi.encodeCall(Safe(payable(treasury)).enableModule, (address(module))));
    }

    function prepare() external checkedNetwork {
        IElectionDeployer module = IElectionDeployer(vm.envAddress("DSC"));
        vm.startBroadcast(vm.envAddress("OPERATOR"));
        address psc = module.deployPaymaster(paymasterCode());
        vm.stopBroadcast();
        console2.log("Stake PSC via Safe", psc);
    }

    function preview() external view checkedNetwork {
        IElectionDeployer module = IElectionDeployer(vm.envAddress("DSC"));
        ElectionPlan memory p = abi.decode(vm.envBytes("PLAN"), (ElectionPlan));
        console2.log("Predicted BBSC", module.predictBoard(p.config.electionRef));
        console2.log("Safe call to DSC");
        console2.logBytes(
            abi.encodeCall(
                module.approveBudget, (p.config.electionRef, keccak256(abi.encode(p)), vm.envUint("BUDGET_WEI"))
            )
        );
    }

    function deploy() external checkedNetwork {
        IElectionDeployer module = IElectionDeployer(vm.envAddress("DSC"));
        ElectionPlan memory p = abi.decode(vm.envBytes("PLAN"), (ElectionPlan));
        vm.broadcast(vm.envAddress("OPERATOR"));
        IBulletinBoard board = module.deployElection(p, vm.envUint("BUDGET_WEI"), boardCode(), accountCode());
        require(address(board) == module.predictBoard(p.config.electionRef));
        console2.log("BBSC", address(board));
    }
}
