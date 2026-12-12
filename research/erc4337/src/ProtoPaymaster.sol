// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IPaymaster, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ProtoBoard} from "./ProtoBoard.sol";
import {ProtoAccount} from "./ProtoAccount.sol";

/// @notice Stakable test paymaster that reads board storage during validation (STO-033).
contract ProtoPaymaster is IPaymaster {
    address public immutable entryPoint;
    ProtoBoard public immutable board;
    uint48 public immutable validUntil;
    uint256 public immutable budget;
    bool public immutable probeOnly;
    uint256 public charged;
    mapping(bytes32 => uint256) public sponsored;

    constructor(address entryPoint_, ProtoBoard board_, uint48 validUntil_, uint256 budget_, bool probeOnly_) {
        entryPoint = entryPoint_;
        board = board_;
        validUntil = validUntil_;
        budget = budget_;
        probeOnly = probeOnly_;
    }

    function validatePaymasterUserOp(PackedUserOperation calldata op, bytes32, uint256 maxCost)
        external
        view
        returns (bytes memory context, uint256 validationData)
    {
        require(msg.sender == entryPoint, "entry point");
        require(bytes4(op.callData[:4]) == ProtoAccount.execute.selector, "selector");
        (address target, bytes memory payload) = abi.decode(op.callData[4:], (address, bytes));
        require(target == address(board) && bytes4(payload) == ProtoBoard.submitBallot.selector, "board");
        bytes32 leaf;
        assembly ("memory-safe") { leaf := mload(add(payload, 36)) }
        require(board.open(), "phase");
        require(board.submissions(leaf) < board.allowance(), "board allowance");
        // C2 isolates STO-033 from own-storage reads and EREP-050's context rule.
        if (probeOnly) return ("", uint256(validUntil) << 160);
        require(sponsored[leaf] < board.allowance(), "sponsor allowance");
        require(charged + maxCost <= budget, "budget");
        return (abi.encode(leaf), uint256(validUntil) << 160);
    }

    function postOp(PostOpMode, bytes calldata context, uint256 actualGasCost, uint256) external {
        require(msg.sender == entryPoint, "entry point");
        bytes32 leaf = abi.decode(context, (bytes32));
        ++sponsored[leaf];
        charged += actualGasCost;
    }

    function deposit() external payable {
        (bool ok,) = entryPoint.call{value: msg.value}(abi.encodeWithSignature("depositTo(address)", address(this)));
        require(ok, "deposit");
    }

    function addStake(uint32 delay) external payable {
        (bool ok,) = entryPoint.call{value: msg.value}(abi.encodeWithSignature("addStake(uint32)", delay));
        require(ok, "stake");
    }

    receive() external payable {}
}
