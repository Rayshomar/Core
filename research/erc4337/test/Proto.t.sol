// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {EntryPoint as EntryPointV07} from "../vendor/v07/core/EntryPoint.sol";
import {EntryPoint as EntryPointV08} from "../vendor/v08/core/EntryPoint.sol";
import {EntryPoint as EntryPointV09} from "../vendor/v09/core/EntryPoint.sol";
import {ProtoBoard} from "../src/ProtoBoard.sol";
import {ProtoAccount} from "../src/ProtoAccount.sol";
import {ProtoPaymaster} from "../src/ProtoPaymaster.sol";

interface IEntryPointTest {
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

contract ProtoTest is Test {
    uint256 constant SECP_KEY = 0xA11CE;
    uint256 constant P256_KEY = 0xB0B;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    IEntryPointTest ep;
    ProtoBoard board;
    ProtoAccount account;
    ProtoPaymaster paymaster;

    function _setup(uint8 version, bool forceSolidity) internal {
        if (version == 7) ep = IEntryPointTest(address(new EntryPointV07()));
        else if (version == 8) ep = IEntryPointTest(address(new EntryPointV08()));
        else ep = IEntryPointTest(address(new EntryPointV09()));
        board = new ProtoBoard(2);
        account = new ProtoAccount(address(ep), board, forceSolidity);
        paymaster = new ProtoPaymaster(address(ep), board, uint48(block.timestamp + 1 days), 100 ether, false);
        board.register(address(account), true);
        board.setOpen(true);
        _fundPaymaster(true);
        vm.deal(address(account), 1 ether);
        account.addStake{value: 1 ether}(1 days);
    }

    function _fundPaymaster(bool stake) internal {
        vm.deal(address(paymaster), 101 ether);
        paymaster.deposit{value: 100 ether}();
        if (stake) paymaster.addStake{value: 1 ether}(1 days);
    }

    function _credential(uint8 kind) internal returns (bytes memory) {
        if (kind == 0) return abi.encode(vm.addr(SECP_KEY));
        (uint256 x, uint256 y) = vm.publicKeyP256(P256_KEY);
        return abi.encode(bytes32(x), bytes32(y));
    }

    function _op(bytes32 leaf, uint256 size) internal view returns (PackedUserOperation memory op) {
        bytes memory data = new bytes(size);
        for (uint256 i = 0; i < size; i += 32) {
            assembly ("memory-safe") { mstore(add(add(data, 32), i), not(0)) }
        }
        op.sender = address(account);
        op.nonce = ep.getNonce(address(account), account.nonceKey(leaf));
        op.callData = abi.encodeCall(
            ProtoAccount.execute, (address(board), abi.encodeCall(ProtoBoard.submitBallot, (leaf, data)))
        );
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | (1_000_000 + size * 20));
        op.preVerificationGas = 150_000 + size * 16;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(300_000), uint128(100_000));
    }

    function _sign(PackedUserOperation memory op, uint8 kind, bytes memory credential)
        internal
        returns (PackedUserOperation memory)
    {
        bytes32 hash = ep.getUserOpHash(op);
        bytes memory proof;
        if (kind == 0) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SECP_KEY, hash);
            proof = abi.encodePacked(r, s, v);
        } else if (kind == 1) {
            (bytes32 r, bytes32 s) = vm.signP256(P256_KEY, hash);
            if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
            proof = abi.encode(r, s);
        } else {
            bytes memory authData = new bytes(37);
            authData[32] = 0x05;
            string memory json = string.concat(
                '{"type":"webauthn.get","challenge":"',
                Base64.encodeURL(abi.encodePacked(hash)),
                '","origin":"https://example.test"}'
            );
            bytes32 digest = sha256(abi.encodePacked(authData, sha256(bytes(json))));
            (bytes32 r, bytes32 s) = vm.signP256(P256_KEY, digest);
            if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
            proof = abi.encode(WebAuthn.WebAuthnAuth(r, s, 23, 1, authData, json));
        }
        op.signature = abi.encode(account.leafFor(kind, credential), kind, credential, proof);
        return op;
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(address(0xBEEF), address(0xBEEF));
        ep.handleOps(ops, payable(address(0xBEEF)));
    }

    function testSignaturesAndGasAcrossEntryPoints() public {
        for (uint8 version = 7; version <= 9; ++version) {
            for (uint8 kind = 0; kind <= 2; ++kind) {
                _setup(version, false);
                bytes memory credential = _credential(kind);
                bytes32 leaf = account.leafFor(kind, credential);
                PackedUserOperation memory op = _sign(_op(leaf, 32), kind, credential);
                uint256 beforeGas = gasleft();
                _handle(op);
                emit log_named_uint("EntryPoint version", version);
                emit log_named_uint("signature kind", kind);
                emit log_named_uint("handleOps gas", beforeGas - gasleft());
                assertEq(board.submissions(leaf), 1);
                assertEq(paymaster.sponsored(leaf), 1);
            }
        }
    }

    function testForcedSolidityP256AndWebAuthn() public {
        for (uint8 version = 7; version <= 9; ++version) {
            for (uint8 kind = 1; kind <= 2; ++kind) {
                _setup(version, true);
                bytes memory credential = _credential(kind);
                bytes32 leaf = account.leafFor(kind, credential);
                PackedUserOperation memory op = _sign(_op(leaf, 32), kind, credential);
                uint256 beforeGas = gasleft();
                _handle(op);
                emit log_named_uint("EntryPoint version", version);
                emit log_named_uint("fallback kind", kind);
                emit log_named_uint("handleOps gas", beforeGas - gasleft());
                assertEq(board.submissions(leaf), 1);
            }
        }
    }

    function testBallotSizedPayloads() public {
        for (uint8 version = 7; version <= 9; ++version) {
            for (uint256 i = 0; i < 2; ++i) {
                _setup(version, false);
                bytes memory credential = _credential(0);
                bytes32 leaf = account.leafFor(0, credential);
                uint256 size = i == 0 ? 18_674 : 28_890;
                PackedUserOperation memory op = _sign(_op(leaf, size), 0, credential);
                uint256 beforeGas = gasleft();
                _handle(op);
                emit log_named_uint("EntryPoint version", version);
                emit log_named_uint("payload bytes", size);
                emit log_named_uint("handleOps gas", beforeGas - gasleft());
                assertEq(board.submissions(leaf), 1);
            }
        }
    }

    function testRefusalsAcrossEntryPoints() public {
        vm.warp(100);
        for (uint8 version = 7; version <= 9; ++version) {
            _setup(version, false);
            bytes memory credential = _credential(0);
            bytes32 leaf = account.leafFor(0, credential);
            PackedUserOperation memory wrongNonce = _op(leaf, 32);
            wrongNonce.nonce = 0;
            wrongNonce = _sign(wrongNonce, 0, credential);
            vm.expectRevert();
            _handle(wrongNonce);
            PackedUserOperation memory wrongLeaf = _op(leaf, 32);
            wrongLeaf.callData = abi.encodeCall(
                ProtoAccount.execute,
                (address(board), abi.encodeCall(ProtoBoard.submitBallot, (bytes32(uint256(1)), new bytes(32))))
            );
            wrongLeaf = _sign(wrongLeaf, 0, credential);
            vm.expectRevert();
            _handle(wrongLeaf);
            board.setOpen(false);
            PackedUserOperation memory closed = _sign(_op(leaf, 32), 0, credential);
            vm.expectRevert();
            _handle(closed);
            board.setOpen(true);
            for (uint256 i = 0; i < 2; ++i) {
                _handle(_sign(_op(leaf, 32), 0, credential));
            }
            PackedUserOperation memory exhausted = _sign(_op(leaf, 32), 0, credential);
            vm.expectRevert();
            _handle(exhausted);
            _setup(version, false);
            paymaster = new ProtoPaymaster(address(ep), board, 1, 100 ether, false);
            _fundPaymaster(true);
            leaf = account.leafFor(0, credential);
            PackedUserOperation memory expired = _sign(_op(leaf, 32), 0, credential);
            vm.expectRevert();
            _handle(expired);
        }
    }

    function testBoardReadProbeOnChainWithAndWithoutStake() public {
        for (uint8 version = 7; version <= 9; ++version) {
            for (uint256 staked = 0; staked < 2; ++staked) {
                _setup(version, false);
                paymaster = new ProtoPaymaster(address(ep), board, uint48(block.timestamp + 1 days), 100 ether, true);
                _fundPaymaster(staked == 1);
                bytes memory credential = _credential(0);
                bytes32 leaf = account.leafFor(0, credential);
                _handle(_sign(_op(leaf, 32), 0, credential));
                assertEq(board.submissions(leaf), 1);
            }
        }
    }
}
