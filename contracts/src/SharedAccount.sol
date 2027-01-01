// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IEntryPoint, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {IBulletinBoard} from "./interfaces/IBulletinBoard.sol";
import {IFinishing} from "./interfaces/IFinishing.sol";
import {ISharedAccount} from "./interfaces/ISharedAccount.sol";

/// @notice A shared SAC with a separate EntryPoint nonce key per eligibility leaf (BA-13).
contract SharedAccount is ISharedAccount {
    /// @notice DSC responsible for registration and staking.
    address public immutable owner;
    /// @notice Trusted EntryPoint for this deployment.
    IEntryPoint public immutable entryPoint;
    /// @inheritdoc ISharedAccount
    mapping(address board => bytes32 root) public roots;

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

    /// @inheritdoc ISharedAccount
    function register(IBulletinBoard board) external onlyOwner {
        bytes32 root = board.eligibility().root;
        if (root == 0 || roots[address(board)] != 0) revert InvalidRoot();
        roots[address(board)] = root;
    }

    /// @notice [BS-03] [BS-04] [BS-05] [BS-06] Authenticate the exact operation hashed by the EntryPoint.
    /// @dev The signature is abi.encode(uint8 role, uint8 kind, bytes credential, uint64 weight,
    /// bytes32[] proof, bytes sig). Only sponsored or already funded operations are allowed.
    /// Validation reads the cached root, never board storage (ERC-7562 STO-010).
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        view
        onlyEntryPoint
        returns (uint256)
    {
        // The first four bytes select the only permitted account entry point.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (op.sender != address(this) || missingAccountFunds != 0 || bytes4(op.callData) != this.execute.selector) {
            revert InvalidOperation();
        }
        (address board, bytes memory payload) = abi.decode(op.callData[4:], (address, bytes));
        (uint8 role, bytes32 leaf, bool valid) = _authenticate(op.signature, userOpHash, roots[board]);
        // Each allowed call starts with a four-byte selector and one full leaf word.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (payload.length < 36 || _role(bytes4(payload)) != role || bytes32(Bytes.slice(payload, 4, 36)) != leaf) {
            revert InvalidOperation();
        }
        // EntryPoint checks the low 64 sequence bits. BA-13 takes the low 192 bits of H(leaf).
        // forge-lint: disable-next-line(unsafe-typecast)
        if (op.nonce >> 64 != uint192(uint256(keccak256(abi.encode(leaf))))) revert InvalidOperation();
        return valid ? ERC4337Utils.SIG_VALIDATION_SUCCESS : ERC4337Utils.SIG_VALIDATION_FAILED;
    }

    /// @dev [DF-17] [BS-03] The board commits to all four credential fields using standard double-hashed leaves.
    function _authenticate(bytes calldata signature, bytes32 digest, bytes32 root)
        private
        view
        returns (uint8 role, bytes32 leaf, bool valid)
    {
        uint8 kind;
        bytes memory credential;
        uint64 weight;
        bytes32[] memory proof;
        bytes memory sig;
        (role, kind, credential, weight, proof, sig) =
            abi.decode(signature, (uint8, uint8, bytes, uint64, bytes32[], bytes));
        leaf = keccak256(bytes.concat(keccak256(abi.encode(role, kind, credential, weight))));
        if (root == 0 || !MerkleProof.verify(proof, root, leaf)) revert InvalidOperation();
        valid = _verify(kind, credential, sig, digest);
    }

    /// @dev [BS-04] [DF-21] Both raw formats sign userOpHash directly. Wallet leaves are self-pay only.
    function _verify(uint8 kind, bytes memory credential, bytes memory sig, bytes32 digest)
        private
        view
        returns (bool)
    {
        if (kind == 2 && credential.length == 20) {
            (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
            // The length check above excludes padded addresses.
            // forge-lint: disable-next-line(unsafe-typecast)
            return err == ECDSA.RecoverError.NoError && signer == address(bytes20(credential));
        }
        if (kind == 1 && credential.length == 64 && sig.length == 64) {
            (bytes32 x, bytes32 y) = abi.decode(credential, (bytes32, bytes32));
            (bytes32 r, bytes32 s) = abi.decode(sig, (bytes32, bytes32));
            return _verifyP256(digest, r, s, x, y);
        }
        return false;
    }

    function _verifyP256(bytes32 digest, bytes32 r, bytes32 s, bytes32 x, bytes32 y)
        internal
        view
        virtual
        returns (bool)
    {
        return P256.verify(digest, r, s, x, y);
    }

    /// @dev [BS-05] Every allowed board function takes the signer's leaf as its first argument.
    function _role(bytes4 selector) private pure returns (uint8) {
        if (selector == IBulletinBoard.submitBallot.selector) return 1;
        if (selector == IBulletinBoard.postDkgMessage.selector || selector == IFinishing.postPartialDecryption.selector)
        {
            return 2;
        }
        revert InvalidOperation();
    }

    /// @inheritdoc ISharedAccount
    function execute(address board, bytes calldata payload) external onlyEntryPoint {
        if (roots[board] == 0 || payload.length < 36) revert InvalidOperation();
        // Only the selector is needed here. The EntryPoint already validated the leaf.
        // forge-lint: disable-next-line(unsafe-typecast)
        _role(bytes4(payload));
        Address.functionCall(board, payload);
    }

    /// @inheritdoc ISharedAccount
    function addStake(uint32 delay) external payable onlyOwner {
        entryPoint.addStake{value: msg.value}(delay);
    }

    /// @inheritdoc ISharedAccount
    function unlockStake() external onlyOwner {
        entryPoint.unlockStake();
    }

    /// @inheritdoc ISharedAccount
    function withdrawStake() external onlyOwner {
        entryPoint.withdrawStake(payable(owner));
    }
}

/// @notice [BS-04] [DF-21] SAC for routes where validation cannot access the P-256 precompile.
/// @dev P256.verify probes 0x100 even when absent. Some bundlers reject that call under ERC-7562 OP-041.
contract SolidityP256Account is SharedAccount {
    constructor(address dsc, IEntryPoint ep) SharedAccount(dsc, ep) {}

    function _verifyP256(bytes32 digest, bytes32 r, bytes32 s, bytes32 x, bytes32 y)
        internal
        view
        override
        returns (bool)
    {
        return P256.verifySolidity(digest, r, s, x, y);
    }
}
