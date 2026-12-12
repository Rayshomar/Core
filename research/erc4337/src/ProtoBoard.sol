// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Minimal calldata bulletin board for ERC-4337 feasibility experiments.
contract ProtoBoard {
    address public immutable owner;
    bool public open;
    uint256 public immutable allowance;
    mapping(address => bool) public registeredAccount;
    mapping(bytes32 => uint256) public submissions;

    event Ballot(bytes32 indexed leaf, bytes data);

    constructor(uint256 allowance_) {
        owner = msg.sender;
        allowance = allowance_;
    }

    function register(address account, bool enabled) external {
        require(msg.sender == owner, "owner");
        registeredAccount[account] = enabled;
    }

    function setOpen(bool value) external {
        require(msg.sender == owner, "owner");
        open = value;
    }

    function submitBallot(bytes32 leaf, bytes calldata data) external {
        require(registeredAccount[msg.sender], "account");
        require(open, "phase");
        require(submissions[leaf] < allowance, "allowance");
        ++submissions[leaf];
        emit Ballot(leaf, data);
    }
}
