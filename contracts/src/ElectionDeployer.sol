// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IElectionDeployer, ElectionPlan} from "./interfaces/IElectionDeployer.sol";
import {IBulletinBoard} from "./interfaces/IBulletinBoard.sol";
import {ISharedAccount} from "./interfaces/ISharedAccount.sol";
import {Paymaster} from "./Paymaster.sol";

/// @dev Minimal Safe module ABI. Operation 0 is CALL.
interface IModuleSafe {
    /// @notice Check whether the owners still authorize the module.
    function isModuleEnabled(address module) external view returns (bool);
    /// @notice Ask the Safe to execute a module transaction.
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool);
}

/// @notice BA-14 Safe module. Only a deposit into the pinned PSC can spend treasury funds via the operator.
/// @dev Safe owners replace the module with Safe.disableModule and Safe.enableModule. Recovery stays Safe-only.
contract ElectionDeployer is IElectionDeployer {
    /// @notice Only the Safe or its enabled, unrevoked operator may perform the requested action.
    error Unauthorized();
    /// @notice Approval, configuration or managed contract checks failed.
    error InvalidPlan();
    /// @notice Creation bytecode differs from the version pinned at installation.
    error InvalidCode();
    /// @notice The Safe did not execute the EntryPoint deposit. The deployment rolls back.
    error FundingFailed();

    struct Approval {
        bytes32 commitment;
        uint256 limit;
    }

    /// @notice Multisig treasury that installed this module.
    IModuleSafe public immutable safe;
    /// @notice Sole destination of module spending, for depositTo of the predicted PSC.
    IEntryPoint public immutable entryPoint;
    /// @notice CREATE2 init code hash of the board.
    bytes32 public immutable boardHash;
    /// @notice CREATE2 init code hash of the SAC including constructor arguments.
    bytes32 public immutable accountHash;
    /// @notice CREATE2 init code hash of the PSC including constructor arguments.
    bytes32 public immutable paymasterHash;
    /// @notice Core deployment operator, zero after permanent revocation.
    address public operator;
    /// @notice Unconsumed plan commitments and maximum deposits in wei.
    mapping(bytes32 electionRef => Approval) public approvals;
    mapping(address => bool) private _managed;

    /// @notice The Safe set or cleared an attempt budget.
    event BudgetApproved(bytes32 indexed electionRef, bytes32 commitment, uint256 limit);
    /// @notice The Safe revoked deployment authority.
    event OperatorRevoked(address indexed operator);
    /// @notice Deployment and funding completed with the indicated deposit in wei.
    event ElectionDeployed(
        bytes32 indexed electionRef, address indexed board, address indexed paymaster, uint256 amount
    );
    /// @notice A new SAC was created for this batch salt.
    event AccountDeployed(bytes32 indexed salt, address indexed account);
    /// @notice The shared PSC was created.
    event PaymasterDeployed(address indexed paymaster);

    /// @param treasury Safe whose owners approve budgets and manage stakes.
    /// @param core Operator that can submit approved deployments.
    /// @param ep Verified EntryPoint shared by this module's SACs and PSC.
    /// @param boardCodeHash Hash of the pinned BBSC creation bytecode, supplied separately due to EIP-170.
    /// @param accountCode SAC creation bytecode without constructor arguments.
    /// @param paymasterCode PSC creation bytecode without constructor arguments.
    constructor(
        IModuleSafe treasury,
        address core,
        IEntryPoint ep,
        bytes32 boardCodeHash,
        bytes memory accountCode,
        bytes memory paymasterCode
    ) {
        if (
            address(treasury).code.length == 0 || core == address(0) || address(ep).code.length == 0
                || boardCodeHash == 0 || accountCode.length == 0 || paymasterCode.length == 0
        ) revert InvalidPlan();
        safe = treasury;
        operator = core;
        entryPoint = ep;
        boardHash = boardCodeHash;
        bytes memory args = abi.encode(address(this), ep);
        accountHash = keccak256(bytes.concat(accountCode, args));
        paymasterHash = keccak256(bytes.concat(paymasterCode, args));
    }

    modifier onlySafe() {
        if (msg.sender != address(safe)) revert Unauthorized();
        _;
    }

    modifier onlyOperator() {
        if (msg.sender != operator || !safe.isModuleEnabled(address(this))) revert Unauthorized();
        _;
    }

    /// @inheritdoc IElectionDeployer
    function approveBudget(bytes32 electionRef, bytes32 commitment, uint256 limit) external onlySafe {
        if (electionRef == 0 || predictBoard(electionRef).code.length != 0) revert InvalidPlan();
        approvals[electionRef] = Approval(commitment, limit);
        emit BudgetApproved(electionRef, commitment, limit);
    }

    /// @inheritdoc IElectionDeployer
    function revokeOperator() external onlySafe {
        emit OperatorRevoked(operator);
        operator = address(0);
    }

    /// @inheritdoc IElectionDeployer
    function predictBoard(bytes32 electionRef) public view returns (address) {
        return Create2.computeAddress(electionRef, boardHash);
    }

    /// @inheritdoc IElectionDeployer
    function predictAccount(bytes32 salt) public view returns (address) {
        return Create2.computeAddress(salt, accountHash);
    }

    /// @inheritdoc IElectionDeployer
    function predictPaymaster() public view returns (address) {
        return Create2.computeAddress(0, paymasterHash);
    }

    /// @inheritdoc IElectionDeployer
    function deployPaymaster(bytes calldata code) external onlyOperator returns (address target) {
        target = _deploy(0, code, paymasterHash);
        emit PaymasterDeployed(target);
    }

    /// @inheritdoc IElectionDeployer
    function prepareAccount(bytes32 salt, bytes calldata code) external onlyOperator returns (address) {
        return _account(salt, code);
    }

    function _deploy(bytes32 salt, bytes calldata code, bytes32 expected) private returns (address target) {
        bytes memory init = bytes.concat(code, abi.encode(address(this), entryPoint));
        if (keccak256(init) != expected) revert InvalidCode();
        target = Create2.deploy(0, salt, init);
        _managed[target] = true;
    }

    function _account(bytes32 salt, bytes calldata code) private returns (address target) {
        target = predictAccount(salt);
        if (!_managed[target]) {
            target = _deploy(salt, code, accountHash);
            emit AccountDeployed(salt, target);
        }
    }

    /// @inheritdoc IElectionDeployer
    function deployElection(
        ElectionPlan calldata plan,
        uint256 amount,
        bytes calldata boardCode,
        bytes calldata accountCode
    ) external onlyOperator returns (IBulletinBoard board) {
        bytes32 ref = plan.config.electionRef;
        Approval memory approved = approvals[ref];
        address psc = predictPaymaster();
        if (
            amount == 0 || amount > approved.limit || !_managed[psc] || plan.config.dsc != address(this)
                || plan.config.coreOperator != operator || plan.config.sacs.length != plan.accountSalts.length
                || keccak256(abi.encode(plan)) != approved.commitment
        ) revert InvalidPlan();
        if (keccak256(boardCode) != boardHash) revert InvalidCode();
        delete approvals[ref];

        board = IBulletinBoard(Create2.deploy(0, ref, boardCode));
        _initialize(board, plan, accountCode);
        Paymaster(psc).activate(board, amount, plan.messagesPerParty);
        if (!safe.execTransactionFromModule(
                address(entryPoint), amount, abi.encodeCall(entryPoint.depositTo, (psc)), 0
            )) {
            revert FundingFailed();
        }
        emit ElectionDeployed(ref, address(board), psc, amount);
    }

    function _initialize(IBulletinBoard board, ElectionPlan calldata plan, bytes calldata accountCode) private {
        board.initialize(plan.config, plan.parties, plan.threshold, plan.eligibility, plan.payloads);
        for (uint256 i; i < plan.accountSalts.length; ++i) {
            address account = _account(plan.accountSalts[i], accountCode);
            if (account != plan.config.sacs[i]) revert InvalidPlan();
            ISharedAccount(account).register(board);
        }
    }

    /// @inheritdoc IElectionDeployer
    function withdraw(uint256 amount) external onlySafe {
        Paymaster(predictPaymaster()).withdraw(amount);
    }

    /// @inheritdoc IElectionDeployer
    function addStake(address target, uint32 delay) external payable onlySafe {
        if (!_managed[target]) revert InvalidPlan();
        ISharedAccount(target).addStake{value: msg.value}(delay);
    }

    /// @inheritdoc IElectionDeployer
    function unlockStake(address target) external onlySafe {
        if (!_managed[target]) revert InvalidPlan();
        ISharedAccount(target).unlockStake();
    }

    /// @inheritdoc IElectionDeployer
    function withdrawStake(address target) external onlySafe {
        if (!_managed[target]) revert InvalidPlan();
        ISharedAccount(target).withdrawStake();
    }

    /// @notice EntryPoint sends stake and deposit withdrawals to this owner. Forward them to the Safe.
    receive() external payable {
        if (msg.sender != address(entryPoint)) revert Unauthorized();
        Address.sendValue(payable(address(safe)), msg.value);
    }
}
