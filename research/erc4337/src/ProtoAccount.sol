// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IAccount, PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {ProtoBoard} from "./ProtoBoard.sol";

/// @notice Shared, stakable test account. Merkle membership is deliberately omitted.
/// @dev Signature = abi.encode(leaf, kind, credential, proof).
contract ProtoAccount is IAccount {
    address public immutable entryPoint;
    ProtoBoard public immutable board;
    bool public immutable forceSolidityP256;

    constructor(address entryPoint_, ProtoBoard board_, bool forceSolidityP256_) {
        entryPoint = entryPoint_;
        board = board_;
        forceSolidityP256 = forceSolidityP256_;
    }

    function nonceKey(bytes32 leaf) public pure returns (uint192) {
        return uint192(uint256(keccak256(abi.encode(leaf))));
    }

    function leafFor(uint8 kind, bytes memory credential) public pure returns (bytes32) {
        return keccak256(abi.encode(kind, credential));
    }

    function execute(address target, bytes calldata payload) external {
        require(msg.sender == entryPoint, "entry point");
        require(target == address(board), "board");
        require(bytes4(payload[:4]) == ProtoBoard.submitBallot.selector, "selector");
        (bool ok, bytes memory reason) = target.call(payload);
        if (!ok) {
            assembly ("memory-safe") { revert(add(reason, 32), mload(reason)) }
        }
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash, uint256 missingFunds)
        external
        returns (uint256)
    {
        require(msg.sender == entryPoint, "entry point");
        (bytes32 leaf, uint8 kind, bytes memory credential, bytes memory proof) =
            abi.decode(op.signature, (bytes32, uint8, bytes, bytes));
        if (leaf != leafFor(kind, credential) || uint192(op.nonce >> 64) != nonceKey(leaf)) return 1;
        if (bytes4(op.callData[:4]) != this.execute.selector) return 1;
        (address target, bytes memory payload) = abi.decode(op.callData[4:], (address, bytes));
        if (target != address(board) || payload.length < 36 || bytes4(payload) != ProtoBoard.submitBallot.selector) {
            return 1;
        }
        bytes32 callLeaf;
        assembly ("memory-safe") { callLeaf := mload(add(payload, 36)) }
        if (callLeaf != leaf || !_verify(kind, credential, proof, opHash)) return 1;
        if (missingFunds != 0) {
            (bool ok,) = payable(entryPoint).call{value: missingFunds}("");
            if (!ok) return 1;
        }
        return 0;
    }

    function _verify(uint8 kind, bytes memory credential, bytes memory proof, bytes32 hash)
        internal
        view
        returns (bool)
    {
        if (kind == 0) {
            address expectedSigner = abi.decode(credential, (address));
            (address recovered, ECDSA.RecoverError recoverError,) = ECDSA.tryRecover(hash, proof);
            return recoverError == ECDSA.RecoverError.NoError && recovered == expectedSigner;
        }
        if (kind == 1) {
            (bytes32 qx, bytes32 qy) = abi.decode(credential, (bytes32, bytes32));
            (bytes32 r, bytes32 s) = abi.decode(proof, (bytes32, bytes32));
            return forceSolidityP256 ? P256.verifySolidity(hash, r, s, qx, qy) : P256.verify(hash, r, s, qx, qy);
        }
        if (kind == 2) {
            (bytes32 qx, bytes32 qy) = abi.decode(credential, (bytes32, bytes32));
            WebAuthn.WebAuthnAuth memory auth = abi.decode(proof, (WebAuthn.WebAuthnAuth));
            bytes memory json = bytes(auth.clientDataJSON);
            if (auth.typeIndex >= json.length || auth.challengeIndex >= json.length) return false;
            if (forceSolidityP256) return _verifyWebAuthnSolidity(hash, auth, qx, qy);
            return WebAuthn.verify(abi.encodePacked(hash), auth, qx, qy);
        }
        return false;
    }

    /// @dev Minimal independent WebAuthn check for forced Solidity P-256 gas measurement.
    function _verifyWebAuthnSolidity(bytes32 hash, WebAuthn.WebAuthnAuth memory auth, bytes32 qx, bytes32 qy)
        internal
        view
        returns (bool)
    {
        if (auth.authenticatorData.length < 37) return false;
        bytes1 flags = auth.authenticatorData[32];
        if ((flags & 0x05) != 0x05 || (flags & 0x10) != 0 && (flags & 0x08) == 0) return false;
        bytes memory json = bytes(auth.clientDataJSON);
        if (!_at(json, auth.typeIndex, bytes('"type":"webauthn.get"'))) return false;
        bytes memory challenge = bytes(string.concat('"challenge":"', Base64.encodeURL(abi.encodePacked(hash)), '"'));
        if (!_at(json, auth.challengeIndex, challenge)) return false;
        return
            P256.verifySolidity(sha256(abi.encodePacked(auth.authenticatorData, sha256(json))), auth.r, auth.s, qx, qy);
    }

    function _at(bytes memory input, uint256 index, bytes memory expected) internal pure returns (bool) {
        if (index > input.length || expected.length > input.length - index) return false;
        for (uint256 i = 0; i < expected.length; ++i) {
            if (input[index + i] != expected[i]) return false;
        }
        return true;
    }

    function addStake(uint32 delay) external payable {
        (bool ok,) = entryPoint.call{value: msg.value}(abi.encodeWithSignature("addStake(uint32)", delay));
        require(ok, "stake");
    }

    receive() external payable {}
}
