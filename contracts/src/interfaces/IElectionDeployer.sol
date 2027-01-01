// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {ElectionConfig, Party, Eligibility, ConfigurationPayloads, IBulletinBoard} from "./IBulletinBoard.sol";

/// @notice Inputs to an atomic election deployment approved by Safe owners (BA-14).
struct ElectionPlan {
    ElectionConfig config;
    Party[] parties;
    uint8 threshold;
    Eligibility eligibility;
    ConfigurationPayloads payloads;
    uint32 messagesPerParty;
    bytes32[] accountSalts;
}

/// @notice Safe module for a dedicated, organizational or operator treasury (BA-14).
interface IElectionDeployer {
    /// @notice Safe-only approval for one attempt and keccak256(abi.encode(plan)). Zero clears the budget.
    function approveBudget(bytes32 electionRef, bytes32 commitment, uint256 limit) external;
    /// @notice Revoke the current operator. Only the Safe can revoke it.
    function revokeOperator() external;
    /// @notice Return unused EntryPoint deposit to the Safe.
    function withdraw(uint256 amount) external;
    /// @notice Stake a managed PSC or SAC with Safe funds.
    function addStake(address target, uint32 delay) external payable;
    /// @notice Begin unstaking a managed PSC or SAC.
    function unlockStake(address target) external;
    /// @notice Return matured stake to the Safe.
    function withdrawStake(address target) external;
    /// @notice Predict the board before preparing ballot metadata and the DKG session.
    function predictBoard(bytes32 electionRef) external view returns (address);
    /// @notice Predict a reusable SAC by batch salt.
    function predictAccount(bytes32 salt) external view returns (address);
    /// @notice Predict the single PSC for this module.
    function predictPaymaster() external view returns (address);
    /// @notice Deploy the pinned PSC before funding any elections.
    function deployPaymaster(bytes calldata code) external returns (address);
    /// @notice Deploy or reuse the pinned SAC, for example to stake ahead of Starting.
    function prepareAccount(bytes32 salt, bytes calldata code) external returns (address);
    /// @notice Consume one approval, deploy and initialize the board, register SACs and fund the PSC atomically.
    function deployElection(
        ElectionPlan calldata plan,
        uint256 amount,
        bytes calldata boardCode,
        bytes calldata accountCode
    ) external returns (IBulletinBoard);
}
