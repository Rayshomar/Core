// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {PackedUserOperation, IEntryPoint} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {EntryPoint} from "entrypoint-v08/core/EntryPoint.sol";
import {BulletinBoard} from "../src/BulletinBoard.sol";
import {IBulletinBoard, Party, ElectionConfig, Eligibility} from "../src/interfaces/IBulletinBoard.sol";
import {IFinishing} from "../src/interfaces/IFinishing.sol";
import {ISharedAccount} from "../src/interfaces/ISharedAccount.sol";
import {BallotFixture} from "./BulletinBoardBallots.t.sol";
import {SignatureVectorsTest} from "./SignatureVectors.t.sol";

interface ITestEntryPoint is IEntryPoint {
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
}

contract SharedAccountTest is BallotFixture {
    uint256 constant KEY = 0x1234;
    uint256 constant PARTY_KEY = 0x5678;
    ITestEntryPoint ep;
    ISharedAccount account;
    BulletinBoard board;
    bytes voterKey;
    bytes partyKey;
    bytes32 voter;
    bytes32 party;
    uint256 private vectorIndex;

    function setupAccount() private {
        setupAccount(false);
    }

    function setupAccount(bool passkey) private {
        ep = ITestEntryPoint(address(new EntryPoint()));
        account = ISharedAccount(vm.deployCode("SharedAccount.sol:SharedAccount", abi.encode(DSC, ep)));
        voterKey = abi.encodePacked(vm.addr(KEY));
        (uint256 x, uint256 y) = vm.publicKeyP256(PARTY_KEY);
        partyKey = abi.encode(x, y);
        if (passkey) {
            (uint256 vx, uint256 vy) = vm.publicKeyP256(KEY);
            voterKey = abi.encode(vx, vy);
        }
        voter = leaf(1, passkey ? 1 : 2, voterKey, WEIGHT);
        party = leaf(2, 1, partyKey, 0);

        board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        config.sacs[0] = address(account);
        config.revotePolicy = LAST_COUNTS;
        config.maxBallotsPerLeaf = 2;
        Party[] memory parties = exampleParties();
        parties[0] = Party(party, 1, partyKey);
        Eligibility memory eligibilityData = exampleEligibility(1);
        eligibilityData.root = Hashes.commutativeKeccak256(voter, party);
        vm.startPrank(DSC);
        board.initialize(config, parties, 2, eligibilityData, configPayloads(1));
        account.register(board);
        vm.stopPrank();
    }

    function operation(address target, bytes32 signer, bytes memory payload)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.nonce = ep.getNonce(op.sender, uint192(uint256(keccak256(abi.encode(signer)))));
        op.callData = abi.encodeCall(ISharedAccount.execute, (target, payload));
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 500_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function ballot(bytes32 signer) private pure returns (bytes memory) {
        return abi.encodeCall(IBulletinBoard.submitBallot, (signer, DATA));
    }

    function dkg(bytes32 signer) private pure returns (bytes memory) {
        return abi.encodeCall(IBulletinBoard.postDkgMessage, (signer, 0, BROADCAST, blob(1, DATA), DATA));
    }

    function share(bytes32 signer) private pure returns (bytes memory) {
        return abi.encodeCall(IFinishing.postPartialDecryption, (signer, blob(1, DATA), DATA));
    }

    function sign(PackedUserOperation memory op, bool authority) private view {
        bytes32 hash = ep.getUserOpHash(op);
        bytes32[] memory proof = new bytes32[](1);
        if (authority) {
            proof[0] = voter;
            (bytes32 r, bytes32 s) = vm.signP256(PARTY_KEY, hash);
            if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
            op.signature = abi.encode(2, 1, partyKey, 0, proof, abi.encode(r, s));
        } else {
            proof[0] = party;
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, hash);
            op.signature = abi.encode(1, 2, voterKey, WEIGHT, proof, abi.encodePacked(r, s, v));
        }
    }

    function validate(PackedUserOperation memory op, bytes32 hash) private returns (uint256) {
        vm.prank(address(ep));
        return account.validateUserOp(op, hash, 0);
    }

    function rejected(PackedUserOperation memory op) private {
        rejected(op, ep.getUserOpHash(op));
    }

    function rejected(PackedUserOperation memory op, bytes32 hash) private {
        vm.prank(address(ep));
        (bool ok, bytes memory result) = address(account).call(abi.encodeCall(account.validateUserOp, (op, hash, 0)));
        if (ok) assertEq(abi.decode(result, (uint256)), 1);
    }

    function handle(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, payable(OUTSIDER));
    }

    /// @notice [BS-03] [BS-04] [BS-05] [BS-06] EntryPoint v0.8 executes both roles on distinct nonce lanes.
    function test_handleOps() public {
        setupAccount();
        ep.depositTo{value: 1 ether}(address(account));
        PackedUserOperation memory op = operation(address(board), party, dkg(party));
        sign(op, true);
        handle(op);
        assertEq(board.dkgMessageCount(), 1);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        op = operation(address(board), voter, ballot(voter));
        sign(op, false);
        handle(op);
        assertEq(board.leafBallotCount(voter), 1);
        ++op.nonce;
        sign(op, false);
        handle(op);
        assertEq(board.leafBallotCount(voter), 2);
    }

    /// @notice [BS-03] Only the DSC can pin a board's actual root, once. No zero roots.
    function test_registration() public {
        setupAccount();
        assertEq(account.roots(address(board)), board.eligibility().root);
        BulletinBoard other = locked(1);
        BulletinBoard emptyBoard = newBoard(DSC);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.register(other);
        vm.startPrank(DSC);
        vm.expectRevert(ISharedAccount.InvalidRoot.selector);
        account.register(board);
        vm.expectRevert(ISharedAccount.InvalidRoot.selector);
        account.register(emptyBoard);
        account.register(other);
        vm.stopPrank();
        assertEq(account.roots(address(other)), other.eligibility().root);
    }

    /// @notice [BS-03] [DF-17] A valid signature needs the right board, proof and weight.
    function test_membership() public {
        setupAccount();
        BulletinBoard other = locked(1);
        PackedUserOperation memory op = operation(address(other), voter, ballot(voter));
        sign(op, false);
        rejected(op);
        vm.prank(DSC);
        account.register(other);
        rejected(op);
        op = operation(address(board), voter, ballot(voter));
        bytes32[] memory proof = new bytes32[](1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, ep.getUserOpHash(op));
        bytes memory sig = abi.encodePacked(r, s, v);
        op.signature = abi.encode(1, 2, voterKey, WEIGHT, proof, sig);
        rejected(op);
        proof[0] = party;
        op.signature = abi.encode(1, 2, voterKey, WEIGHT + 1, proof, sig);
        rejected(op);
        op.signature = hex"00";
        rejected(op);
    }

    /// @notice [BS-05] Sign each disallowed call with the correct key, proof and nonce.
    function test_boundCalls() public {
        setupAccount();
        bytes[] memory calls = new bytes[](7);
        calls[0] = ballot(OTHER_AIDED_LEAF);
        calls[1] = dkg(voter);
        calls[2] = share(voter);
        calls[3] = abi.encodeCall(IBulletinBoard.cancel, ());
        calls[4] = abi.encodePacked(IBulletinBoard.submitBallot.selector, bytes31(voter));
        calls[5] = abi.encodeCall(IBulletinBoard.submitBallotDirect, (WEIGHT, new bytes32[](0), DATA));
        calls[6] = abi.encodeWithSelector(bytes4(0xdeadbeef), voter);
        for (uint256 i; i < calls.length; ++i) {
            PackedUserOperation memory op = operation(address(board), voter, calls[i]);
            sign(op, false);
            rejected(op);
        }
        calls[0] = ballot(party);
        calls[1] = dkg(OTHER_AUTHORITY);
        calls[2] = share(OTHER_AUTHORITY);
        for (uint256 i; i < 3; ++i) {
            PackedUserOperation memory op = operation(address(board), party, calls[i]);
            sign(op, true);
            rejected(op);
        }
        PackedUserOperation memory valid = operation(address(board), party, share(party));
        sign(valid, true);
        assertEq(validate(valid, ep.getUserOpHash(valid)), 0);
        valid.callData = abi.encodeWithSelector(bytes4(0xdeadbeef), address(board), share(party));
        sign(valid, true);
        rejected(valid);
        valid.callData = hex"00";
        sign(valid, true);
        rejected(valid);
    }

    /// @notice [BS-04] [BS-06] Wrong digest or nonce key fails. Validation reads only account state.
    function test_nonceAndStorage() public {
        setupAccount();
        PackedUserOperation memory op = operation(address(board), voter, ballot(voter));
        sign(op, false);
        bytes32 hash = ep.getUserOpHash(op);
        assertStorage(op, hash);
        assertEq(validate(op, keccak256("wrong digest")), 1);
        op.nonce ^= uint256(1) << 64;
        sign(op, false);
        rejected(op);
        op = operation(address(board), party, dkg(party));
        sign(op, true);
        assertStorage(op, ep.getUserOpHash(op));
    }

    /// @notice [BS-04] [DF-21] SAC-01: a bundler can reject even a probe of the P-256 precompile.
    function test_solidityOnlyValidation() public {
        setupAccount();
        account = ISharedAccount(vm.deployCode("SharedAccount.sol:SolidityP256Account", abi.encode(DSC, ep)));
        vm.prank(DSC);
        account.register(board);
        PackedUserOperation memory op = operation(address(board), party, dkg(party));
        sign(op, true);
        vm.expectCall(address(0x100), bytes(""), 0);
        assertStorage(op, ep.getUserOpHash(op));
        assertEq(validate(op, keccak256("wrong digest")), 1);
    }

    function assertStorage(PackedUserOperation memory op, bytes32 hash) private {
        vm.record();
        assertEq(validate(op, hash), 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(reads.length, 1);
        assertEq(writes.length, 0);
        (reads, writes) = vm.accesses(address(board));
        assertEq(reads.length + writes.length, 0);
    }

    /// @notice [BS-05] EntryPoint-only, no arbitrary selector, target or value. Bubble board failures.
    function test_executionBoundary() public {
        setupAccount();
        PackedUserOperation memory op = operation(address(board), voter, ballot(voter));
        sign(op, false);
        bytes32 hash = ep.getUserOpHash(op);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.validateUserOp(op, hash, 0);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.execute(address(board), ballot(voter));
        vm.deal(address(ep), 1 ether);
        vm.startPrank(address(ep));
        vm.expectRevert(ISharedAccount.InvalidOperation.selector);
        account.validateUserOp(op, hash, 1);
        vm.expectRevert(ISharedAccount.InvalidOperation.selector);
        account.execute(OUTSIDER, ballot(voter));
        vm.expectRevert(ISharedAccount.InvalidOperation.selector);
        account.execute(address(board), abi.encodeCall(IBulletinBoard.cancel, ()));
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        account.execute(address(board), ballot(voter));
        vm.stopPrank();
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        vm.prank(address(ep));
        (bool ok,) = address(account).call{value: 1}(op.callData);
        assertFalse(ok);
        assertEq(board.ballotCount(), 0);
    }

    /// @notice [BS-05] Only the DSC can stake, unlock and recover funds, subject to the EntryPoint delay.
    function test_staking() public {
        setupAccount();
        vm.deal(DSC, 1 ether);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.addStake{value: 1}(1 days);
        vm.prank(DSC);
        account.addStake{value: 1 ether}(1 days);
        assertTrue(EntryPoint(payable(address(ep))).getDepositInfo(address(account)).staked);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.unlockStake();
        vm.prank(DSC);
        account.unlockStake();
        vm.prank(DSC);
        vm.expectRevert();
        account.withdrawStake();
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(ISharedAccount.Unauthorized.selector);
        account.withdrawStake();
        vm.prank(DSC);
        account.withdrawStake();
        assertEq(DSC.balance, 1 ether);
    }

    // One-leaf boards isolate the signature verdict from membership and call validation.
    function vector(uint8 role, uint8 kind, bytes memory key, bytes memory sig)
        private
        returns (PackedUserOperation memory op)
    {
        bytes32 signer = leaf(role, kind, key, WEIGHT);
        address target = vm.addr(++vectorIndex);
        Eligibility memory eligibilityData = exampleEligibility(1);
        eligibilityData.root = signer;
        vm.mockCall(target, abi.encodeCall(IBulletinBoard.eligibility, ()), abi.encode(eligibilityData));
        vm.prank(DSC);
        account.register(IBulletinBoard(target));
        op = operation(target, signer, ballot(signer));
        op.signature = abi.encode(role, kind, key, WEIGHT, new bytes32[](0), sig);
    }

    /// @notice [BS-04] [DF-21] Drive both sets of shared signature vectors through the SAC.
    function test_signatureVectors() public {
        setupAccount();
        string memory file = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/signatures.json"));
        SignatureVectorsTest.P256Case[] memory raw = abi.decode(
            vm.parseJsonTypeArray(
                file, ".p256", "P256Case(string name,bytes32 hash,bytes public_key,bytes sig,bool valid)"
            ),
            (SignatureVectorsTest.P256Case[])
        );
        for (uint256 i; i < raw.length; ++i) {
            SignatureVectorsTest.P256Case memory c = raw[i];
            assertEq(validate(vector(1, 1, c.public_key, c.sig), c.hash), c.valid ? 0 : 1, c.name);
        }
        SignatureVectorsTest.RecoverCase[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                file,
                ".secp256k1",
                "RecoverCase(string name,bytes32 hash,address account,bytes sig,address recovered,bool valid)"
            ),
            (SignatureVectorsTest.RecoverCase[])
        );
        for (uint256 i; i < cases.length; ++i) {
            SignatureVectorsTest.RecoverCase memory c = cases[i];
            assertEq(validate(vector(1, 2, abi.encodePacked(c.account), c.sig), c.hash), c.valid ? 0 : 1, c.name);
        }
    }

    /// @notice [BS-04] [EL-15] [DF-21] Both deployment routes match the Rust assertion verdicts.
    function test_webAuthnVectors() public {
        vm.skip(true); // pending #30
        setupAccount();
        string memory file = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/signatures.json"));
        SignatureVectorsTest.P256Case[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                file, ".webauthn", "P256Case(string name,bytes32 hash,bytes public_key,bytes sig,bool valid)"
            ),
            (SignatureVectorsTest.P256Case[])
        );
        assertGt(cases.length, 0);
        checkAssertions(cases);
        account = ISharedAccount(vm.deployCode("SharedAccount.sol:SolidityP256Account", abi.encode(DSC, ep)));
        vm.expectCall(address(0x100), bytes(""), 0);
        checkAssertions(cases);
    }

    function checkAssertions(SignatureVectorsTest.P256Case[] memory cases) private {
        for (uint256 i; i < cases.length; ++i) {
            SignatureVectorsTest.P256Case memory c = cases[i];
            assertEq(validate(vector(1, 1, c.public_key, c.sig), c.hash), c.valid ? 0 : 1, c.name);
        }
    }

    /// @notice [BS-04] [EL-15] [DF-22] Sign the actual EntryPoint hash. Re-encoding cannot authorize a new nonce.
    function test_webAuthnBallot() public {
        vm.skip(true); // pending #30
        setupAccount(true);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        ep.depositTo{value: 1 ether}(address(account));
        PackedUserOperation memory op = operation(address(board), voter, ballot(voter));
        bytes32 hash = ep.getUserOpHash(op);
        bytes memory auth = abi.encodePacked(bytes32(0), hex"0500000001");
        string memory prefix = '{"type":"webauthn.get",';
        string memory json = string.concat(prefix, '"challenge":"', Base64.encodeURL(abi.encode(hash)), '"}');
        (bytes32 r, bytes32 s) = vm.signP256(KEY, sha256(abi.encodePacked(auth, sha256(bytes(json)))));
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        bytes memory sig = abi.encode(r, s, bytes(prefix).length, 1, auth, json);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = party;
        op.signature = abi.encode(1, 1, voterKey, WEIGHT, proof, sig);
        uint256 beforeGas = gasleft();
        uint256 verdict = validate(op, hash);
        emit log_named_uint("WebAuthn validation gas", beforeGas - gasleft());
        assertEq(verdict, 0);
        assertStorage(op, hash);
        handle(op);
        assertEq(board.leafBallotCount(voter), 1);
        op.signature = abi.encode(1, 1, voterKey, WEIGHT, proof, bytes.concat(sig, hex"ff"));
        assertEq(ep.getUserOpHash(op), hash);
        assertEq(validate(op, hash), 0);
        ++op.nonce;
        assertEq(validate(op, ep.getUserOpHash(op)), 1);
    }

    /// @notice [BS-04] [BS-05] Even a committed leaf cannot use wallet, unknown role or padded credentials.
    function test_invalidCredentials() public {
        setupAccount();
        bytes32 hash = keccak256("operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, hash);
        bytes memory sig = abi.encodePacked(r, s, v);
        assertEq(validate(vector(1, 3, voterKey, sig), hash), 1);
        assertEq(validate(vector(1, 2, bytes.concat(voterKey, hex"00"), sig), hash), 1);
        rejected(vector(3, 2, voterKey, sig), hash);
    }
}
