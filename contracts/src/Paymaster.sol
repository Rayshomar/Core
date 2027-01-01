// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IEntryPoint, IPaymaster, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IBulletinBoard, ElectionConfig, BlobRef, Party} from "./interfaces/IBulletinBoard.sol";
import {IFinishing} from "./interfaces/IFinishing.sol";
import {ISharedAccount} from "./interfaces/ISharedAccount.sol";

/// @notice Staked v0.8 PSC shared by one DSC's elections (BA-13).
contract Paymaster is IPaymaster {
    error Unauthorized();
    error NotSponsored();

    address public immutable owner;
    IEntryPoint public immutable entryPoint;
    /// @notice [BS-10] Wei available after charges and outstanding reservations.
    mapping(IBulletinBoard => uint256) public remaining;
    /// @notice [BS-11] Includes reverted operations and outstanding reservations across all SACs.
    mapping(IBulletinBoard => mapping(bytes32 => uint256)) public sponsored;
    // Outstanding ballots and partials also consume board capacity before execution.
    mapping(IBulletinBoard => mapping(bytes32 => uint256)) private _pending;

    struct Policy {
        address operator;
        uint32 roundSecs;
        uint32 messages;
        uint16 parties;
        uint16 cap;
        uint48 start;
        uint48 end;
        uint48 deadline;
        uint16 round;
        uint8 strategy;
        bool single;
        mapping(address => bool) accounts;
    }
    mapping(IBulletinBoard => Policy) private _policies;

    event Activated(IBulletinBoard indexed board, uint256 budget, uint32 messages);
    event RoundOpened(IBulletinBoard indexed board, uint16 round, uint48 deadline);
    event Charged(IBulletinBoard indexed board, bytes32 indexed leaf, uint256 cost);

    constructor(address dsc, IEntryPoint ep) {
        if (dsc == address(0) || address(ep).code.length == 0) revert Unauthorized();
        owner = dsc;
        entryPoint = ep;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != address(entryPoint)) revert Unauthorized();
        _;
    }

    /// @notice [BS-07] [BS-08] [BS-10] Freeze one budget and the backend's DKG message count per authority.
    /// @dev The DSC approves the board and its SAC list. Cache immutable fields outside validation.
    function activate(IBulletinBoard board, uint256 budget, uint32 messages) external onlyOwner {
        Policy storage p = _policies[board];
        if (p.operator != address(0) || budget == 0 || messages == 0 || board.phase() != IBulletinBoard.Phase.Locked) {
            revert NotSponsored();
        }
        ElectionConfig memory c = board.configuration();
        if (
            c.dsc != owner || c.sacs.length == 0 || c.startTime >= c.endTime || c.endTime < 2
                || c.deadlines.dkgRoundSecs == 0 || c.maxBallotsPerLeaf == 0
                || (c.revotePolicy != 1 && c.revotePolicy != 2)
        ) {
            revert NotSponsored();
        }
        for (uint256 i; i < c.sacs.length; ++i) {
            p.accounts[c.sacs[i]] = true;
        }
        (Party[] memory parties,) = board.keyHolders();
        p.parties = SafeCast.toUint16(parties.length);
        p.operator = c.coreOperator;
        p.roundSecs = c.deadlines.dkgRoundSecs;
        p.messages = messages;
        p.cap = c.maxBallotsPerLeaf;
        p.start = SafeCast.toUint48(c.startTime);
        p.end = SafeCast.toUint48(c.endTime);
        p.strategy = c.storageStrategy;
        p.single = c.revotePolicy == 1;
        remaining[board] = budget;
        emit Activated(board, budget, messages);
    }

    /// @notice [BS-09] Core opens each sponsored DKG round once, starting at zero (KG-12).
    /// @dev Read the clock here, never during UserOp validation.
    function openRound(IBulletinBoard board, uint16 round) external {
        Policy storage p = _policies[board];
        if (msg.sender != p.operator) revert Unauthorized();
        (bool published,,) = board.sponsorshipState(0);
        if (published || board.phase() != IBulletinBoard.Phase.Locked || round != (p.deadline == 0 ? 0 : p.round + 1)) {
            revert NotSponsored();
        }
        p.round = round;
        p.deadline = SafeCast.toUint48(block.timestamp + p.roundSecs);
        emit RoundOpened(board, round, p.deadline);
    }

    /// @notice [BS-07] [BS-08] [BS-10] Reserve the prefund before EntryPoint validates the next operation.
    function validatePaymasterUserOp(PackedUserOperation calldata op, bytes32, uint256 maxCost)
        external
        onlyEntryPoint
        returns (bytes memory context, uint256 validationData)
    {
        uint256 postGas = ERC4337Utils.paymasterPostOpGasLimit(op);
        if (
            bytes4(op.callData) != ISharedAccount.execute.selector || ERC4337Utils.paymaster(op) != address(this)
                || postGas < 50_000 || postGas > 100_000
        ) revert NotSponsored();
        (IBulletinBoard board, bytes memory payload) = abi.decode(op.callData[4:], (IBulletinBoard, bytes));
        if (!_policies[board].accounts[op.sender] || maxCost > remaining[board]) revert NotSponsored();
        bytes32 leaf;
        (leaf, validationData) = _reserve(board, payload);
        remaining[board] -= maxCost;
        context = abi.encode(board, leaf, maxCost, postGas, bytes4(payload));
    }

    /// @dev [BS-09] [BS-11] [BS-23] The SAC has already bound the selector and leaf to the signer.
    function _reserve(IBulletinBoard board, bytes memory payload) private returns (bytes32 leaf, uint256 window) {
        Policy storage p = _policies[board];
        bytes memory args = Bytes.slice(payload, 4);
        leaf = abi.decode(args, (bytes32));
        uint256 count = sponsored[board][leaf];
        uint256 pending = _pending[board][leaf];
        if (bytes4(payload) == IBulletinBoard.submitBallot.selector) {
            (, bytes memory data) = abi.decode(args, (bytes32, bytes));
            (, bool blocked,) = board.sponsorshipState(leaf);
            if (
                board.phase() != IBulletinBoard.Phase.Open || board.partyIndex(leaf) != 0 || blocked || data.length == 0
                    || data.length > board.MAX_BALLOT_BYTES() || count >= p.cap
                    || board.leafBallotCount(leaf) + pending >= p.cap || (p.single && pending != 0)
            ) revert NotSponsored();
            // v0.8 accepts (validAfter, validUntil], while voting is [start, end).
            window = ERC4337Utils.packValidationData(true, p.start == 0 ? 0 : p.start - 1, p.end - 1);
        } else {
            uint48 until = _authority(board, bytes4(payload), args, leaf, count, pending);
            window = ERC4337Utils.packValidationData(true, 0, until);
        }
        if (bytes4(payload) != IBulletinBoard.postDkgMessage.selector) _pending[board][leaf] = pending + 1;
        sponsored[board][leaf] = count + 1;
    }

    /// @dev [BS-09] [BS-11] Keep one slot for the partial in addition to DKG and two provisional retries.
    function _authority(
        IBulletinBoard board,
        bytes4 selector,
        bytes memory args,
        bytes32 leaf,
        uint256 count,
        uint256 pending
    ) private view returns (uint48 until) {
        Policy storage p = _policies[board];
        if (leaf == 0 || board.partyIndex(leaf) == 0) revert NotSponsored();
        (bool published,, bool contributed) = board.sponsorshipState(leaf);
        uint256 dkgLimit = uint256(p.messages) + 2;
        BlobRef memory data;
        bytes memory payload;
        if (selector == IBulletinBoard.postDkgMessage.selector) {
            uint16 round;
            uint16 to;
            (, round, to, data, payload) = abi.decode(args, (bytes32, uint16, uint16, BlobRef, bytes));
            if (
                board.phase() != IBulletinBoard.Phase.Locked || published || p.deadline == 0 || round != p.round
                    || count >= dkgLimit || to == 0 || (to != type(uint16).max && to > p.parties)
            ) revert NotSponsored();
            until = p.deadline;
        } else if (selector == IFinishing.postPartialDecryption.selector) {
            (, data, payload) = abi.decode(args, (bytes32, BlobRef, bytes));
            (,, uint256 deadline,) = board.deadlines();
            if (
                board.phase() != IBulletinBoard.Phase.Tallying || deadline == 0 || board.partialCount() == 0
                    || contributed || pending != 0 || count >= dkgLimit + 1
            ) revert NotSponsored();
            until = SafeCast.toUint48(deadline);
        } else {
            revert NotSponsored();
        }
        if (data.strategy != p.strategy) revert NotSponsored();
        if (data.strategy == 3) {
            if (
                payload.length != 0 || data.hash == 0 || bytes(data.uri).length <= 7
                    || bytes7(bytes(data.uri)) != "ipfs://"
            ) {
                revert NotSponsored();
            }
        } else if (bytes(data.uri).length != 0 || payload.length != data.size || keccak256(payload) != data.hash) {
            revert NotSponsored();
        }
    }

    /// @notice [BS-10] Settle success and revert alike. v0.8 excludes final settlement from actualGasCost.
    /// @dev Allow the bounded postOp limit plus 10,000 gas for EntryPoint overhead, never more than prefund.
    function postOp(PostOpMode, bytes calldata context, uint256 actualGasCost, uint256 fee) external onlyEntryPoint {
        (IBulletinBoard board, bytes32 leaf, uint256 prefund, uint256 postGas, bytes4 selector) =
            abi.decode(context, (IBulletinBoard, bytes32, uint256, uint256, bytes4));
        uint256 charge = actualGasCost + (postGas + 10_000) * fee;
        if (charge > prefund) charge = prefund;
        remaining[board] += prefund - charge;
        if (selector != IBulletinBoard.postDkgMessage.selector) --_pending[board][leaf];
        emit Charged(board, leaf, charge);
    }

    /// @notice Deposit DSC funds at EntryPoint.
    function deposit() external payable onlyOwner {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    /// @notice Return deposit funds only to the DSC.
    function withdraw(uint256 amount) external onlyOwner {
        entryPoint.withdrawTo(payable(owner), amount);
    }

    /// @notice Stake this PSC for validation storage access.
    function addStake(uint32 delay) external payable onlyOwner {
        entryPoint.addStake{value: msg.value}(delay);
    }

    /// @notice Start the EntryPoint unstaking delay.
    function unlockStake() external onlyOwner {
        entryPoint.unlockStake();
    }

    /// @notice Release unlocked stake only to the DSC.
    function withdrawStake() external onlyOwner {
        entryPoint.withdrawStake(payable(owner));
    }
}
