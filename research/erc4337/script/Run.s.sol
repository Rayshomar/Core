// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script} from "forge-std/Script.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ProtoAccount} from "../src/ProtoAccount.sol";
import {ProtoBoard} from "../src/ProtoBoard.sol";

interface IEntryPointRun {
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
}

/// @notice Builds and signs UserOps for the Node runner to submit through a bundler RPC.
contract Run is Script {
    using Strings for uint256;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    function run() external {
        string memory caseId = vm.envString("CASE_ID");
        address entryPoint = vm.envAddress("ENTRYPOINT_ADDRESS");
        address board = vm.envAddress("BOARD_ADDRESS");
        address account = vm.envAddress("ACCOUNT_ADDRESS");
        address paymaster = vm.envAddress("PAYMASTER_ADDRESS");
        uint256 privateKey = vm.envUint("SIGNER_PRIVATE_KEY");
        uint256 keyOffset = vm.envOr("SIGNER_KEY_OFFSET", uint256(0));
        uint256 count = vm.envOr("SEND_COUNT", uint256(1));
        uint256 payloadBytes = vm.envOr("PAYLOAD_BYTES", uint256(32));
        uint8 kind = uint8(vm.envOr("SIGNATURE_KIND", uint256(0)));

        if (_is(caseId, "C1-unstaked")) account = vm.envAddress("UNSTAKED_ACCOUNT_ADDRESS");
        if (_is(caseId, "C2-staked")) paymaster = vm.envAddress("PROBE_PAYMASTER_ADDRESS");
        if (_is(caseId, "C2-unstaked")) paymaster = vm.envAddress("UNSTAKED_PAYMASTER_ADDRESS");
        if (_is(caseId, "C3-fallback")) account = vm.envAddress("FALLBACK_ACCOUNT_ADDRESS");
        if (_is(caseId, "C5-expired")) paymaster = vm.envAddress("EXPIRED_PAYMASTER_ADDRESS");
        if (_is(caseId, "C5-near")) paymaster = vm.envAddress("NEAR_PAYMASTER_ADDRESS");
        if (_is(caseId, "C3-precompile")) {
            _probePrecompile(caseId);
            return;
        }
        require(count > 0 && count <= 64, "SEND_COUNT 1..64");
        require(payloadBytes <= 131072, "PAYLOAD_BYTES <= 128 KiB");
        require(kind <= 2, "signature kind 0..2");
        for (uint256 i = 0; i < count; ++i) {
            PackedUserOperation memory op =
                _build(entryPoint, account, board, paymaster, kind, privateKey + keyOffset + i, payloadBytes);
            string memory params = string.concat("[", _json(op), ",\"", vm.toString(entryPoint), "\"]");
            _queue(caseId, i, "eth_sendUserOperation", params);
        }
    }

    function _build(
        address entryPoint,
        address account,
        address board,
        address paymaster,
        uint8 kind,
        uint256 key,
        uint256 payloadLength
    ) internal returns (PackedUserOperation memory op) {
        bytes memory credential;
        if (kind == 0) {
            credential = abi.encode(vm.addr(key));
        } else {
            (uint256 x, uint256 y) = vm.publicKeyP256(key);
            credential = abi.encode(bytes32(x), bytes32(y));
        }
        bytes32 leaf = keccak256(abi.encode(kind, credential));
        op.sender = account;
        op.nonce = IEntryPointRun(entryPoint).getNonce(account, uint192(uint256(keccak256(abi.encode(leaf)))));
        bytes memory payload = new bytes(payloadLength);
        // Ciphertexts are high-entropy bytes; zero-filled calldata understates L1 data cost.
        for (uint256 i = 0; i < payloadLength; i += 32) {
            assembly ("memory-safe") { mstore(add(add(payload, 32), i), not(0)) }
        }
        op.callData =
            abi.encodeCall(ProtoAccount.execute, (board, abi.encodeCall(ProtoBoard.submitBallot, (leaf, payload))));
        uint256 verificationGas = vm.envOr("VERIFICATION_GAS_LIMIT", uint256(1_500_000));
        uint256 callGas = vm.envOr("CALL_GAS_LIMIT", uint256(1_000_000 + payloadLength * 20));
        uint256 priorityFee = vm.envOr("MAX_PRIORITY_FEE_PER_GAS_WEI", uint256(1 gwei));
        uint256 maxFee = vm.envOr("MAX_FEE_PER_GAS_WEI", block.basefee * 2 + 1 gwei);
        require(verificationGas <= type(uint128).max && callGas <= type(uint128).max, "gas limit overflow");
        require(priorityFee <= maxFee && maxFee <= type(uint128).max, "fee overflow");
        op.accountGasLimits = bytes32((verificationGas << 128) | callGas);
        op.preVerificationGas = vm.envOr("PRE_VERIFICATION_GAS", uint256(150_000 + payloadLength * 16));
        op.gasFees = bytes32((priorityFee << 128) | maxFee);
        op.paymasterAndData = abi.encodePacked(paymaster, uint128(300_000), uint128(100_000));
        bytes32 hash = IEntryPointRun(entryPoint).getUserOpHash(op);
        op.signature = abi.encode(leaf, kind, credential, _proof(kind, key, hash));
    }

    function _proof(uint8 kind, uint256 key, bytes32 hash) internal returns (bytes memory) {
        if (kind == 0) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
            return abi.encodePacked(r, s, v);
        }
        if (kind == 1) {
            (bytes32 r, bytes32 s) = vm.signP256(key, hash);
            if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
            return abi.encode(r, s);
        }
        bytes memory authData = new bytes(37);
        authData[32] = 0x05;
        string memory json = string.concat(
            '{"type":"webauthn.get","challenge":"',
            Base64.encodeURL(abi.encodePacked(hash)),
            '","origin":"https://example.test"}'
        );
        bytes32 digest = sha256(abi.encodePacked(authData, sha256(bytes(json))));
        (bytes32 r, bytes32 s) = vm.signP256(key, digest);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encode(WebAuthn.WebAuthnAuth(r, s, 23, 1, authData, json));
    }

    function _json(PackedUserOperation memory op) internal pure returns (string memory) {
        uint256 callGas = uint128(uint256(op.accountGasLimits));
        uint256 verificationGas = uint256(op.accountGasLimits) >> 128;
        uint256 priorityFee = uint256(op.gasFees) >> 128;
        uint256 maxFee = uint128(uint256(op.gasFees));
        return string.concat(
            '{"sender":"',
            Strings.toHexString(op.sender),
            '","nonce":"',
            _qty(op.nonce),
            '","callData":"',
            Strings.toHexString(op.callData),
            '","callGasLimit":"',
            _qty(callGas),
            '","verificationGasLimit":"',
            _qty(verificationGas),
            '","preVerificationGas":"',
            _qty(op.preVerificationGas),
            '","maxFeePerGas":"',
            _qty(maxFee),
            '","maxPriorityFeePerGas":"',
            _qty(priorityFee),
            '","paymaster":"',
            Strings.toHexString(address(bytes20(op.paymasterAndData))),
            '","paymasterVerificationGasLimit":"',
            _qty(300_000),
            '","paymasterPostOpGasLimit":"',
            _qty(100_000),
            '","paymasterData":"0x","signature":"',
            Strings.toHexString(op.signature),
            '"}'
        );
    }

    function _qty(uint256 value) internal pure returns (string memory) {
        bytes memory padded = bytes(value.toHexString());
        uint256 start = 2;
        while (start + 1 < padded.length && padded[start] == bytes1("0")) ++start;
        bytes memory trimmed = new bytes(padded.length - start + 2);
        trimmed[0] = bytes1("0");
        trimmed[1] = bytes1("x");
        for (uint256 i = start; i < padded.length; ++i) {
            trimmed[i - start + 2] = padded[i];
        }
        return string(trimmed);
    }

    function _queue(string memory caseId, uint256 index, string memory method, string memory params) internal {
        string memory json = vm.serializeString("queued", "case", caseId);
        json = vm.serializeUint("queued", "index", index);
        json = vm.serializeString("queued", "method", method);
        json = vm.serializeString("queued", "params", params);
        vm.writeJson(json, string.concat("results/queued/", caseId, "-", vm.toString(index), ".json"));
    }

    function _probePrecompile(string memory caseId) internal {
        // Valid Wycheproof vector also used by OpenZeppelin P256._tryVerifyNative.
        bytes memory input = abi.encodePacked(
            bytes32(0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023),
            bytes32(uint256(5)),
            bytes32(uint256(1)),
            bytes32(0xa71af64de5126a4a4e02b7922d66ce9415ce88a4c9d25514d91082c8725ac957),
            bytes32(0x5d47723c8fbe580bb369fec9c2665d8e30a435b9932645482e7c9f11e872296b)
        );
        string memory params = string.concat(
            '[{"to":"0x0000000000000000000000000000000000000100","data":"', Strings.toHexString(input), '"},"latest"]'
        );
        _queue(caseId, 0, "eth_call", params);
    }

    function _is(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
