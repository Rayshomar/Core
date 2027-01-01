// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IAccount} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {IBulletinBoard} from "./IBulletinBoard.sol";

/// @notice Shared ERC-4337 account for aided voters and authorities (BA-13).
interface ISharedAccount is IAccount {
    /// @notice Only the DSC can register boards and manage the stake. Only the EntryPoint can use the account.
    error Unauthorized();
    /// @notice A board needs a nonzero frozen root and can be registered only once.
    error InvalidRoot();
    /// @notice The signed operation does not authorize this call.
    error InvalidOperation();

    /// @notice [BS-03] Frozen eligibility root by board. Zero means unregistered.
    function roots(address board) external view returns (bytes32);

    /// @notice The DSC copies the root from a board after initialization.
    function register(IBulletinBoard board) external;

    /// @notice [BS-05] Forward a validated ballot, DKG message or partial without value.
    function execute(address board, bytes calldata payload) external;

    /// @notice Stake the attached funds at the EntryPoint for this shared sender.
    function addStake(uint32 delay) external payable;

    /// @notice Start the EntryPoint's unstaking delay.
    function unlockStake() external;

    /// @notice Return the unlocked stake to the DSC.
    function withdrawStake() external;
}
