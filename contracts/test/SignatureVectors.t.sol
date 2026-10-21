// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @notice Checks every verdict of test-vectors/signatures.json (generated with Foundry's cheatcodes by
/// script/signature-vectors.sh) with the vendored OpenZeppelin libraries, which the SAC calls: `P256`, `WebAuthn`,
/// `ECDSA.tryRecover` and `MessageHashUtils`. The Rust tests of `protocol` read the same file, so Rust and the SAC
/// agree on every case.
contract SignatureVectorsTest is Test {
    struct P256Case {
        string name;
        bytes32 hash;
        bytes public_key;
        bytes sig;
        bool valid;
    }

    struct RecoverCase {
        string name;
        bytes32 hash;
        address account;
        bytes sig;
        address recovered;
        bool valid;
    }

    struct Eip191Case {
        string name;
        bytes32 hash;
        bytes32 eth_signed_hash;
        address account;
        bytes sig;
        address recovered;
        bool valid;
    }

    struct PopCase {
        string name;
        bytes32 core_instance_id;
        bytes16 election_id;
        uint32 attempt_no;
        string external_id;
        uint8 kind;
        bytes credential;
        bytes32 reg_msg;
        bytes sig;
        bool valid;
    }

    string internal constant P256_TYPE = "P256Case(string name,bytes32 hash,bytes public_key,bytes sig,bool valid)";

    function vectors() internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/signatures.json"));
    }

    function p256Cases(string memory section) internal view returns (P256Case[] memory) {
        return abi.decode(vm.parseJsonTypeArray(vectors(), section, P256_TYPE), (P256Case[]));
    }

    /// @dev [DF-21] A kind-1 signature over `hash`: 64 bytes are raw `r‖s` for `P256.verify`; anything else is a
    /// WebAuthn assertion, decoded by `WebAuthn.tryDecodeAuth`, with both indices below the client data length
    /// (ADR-0072, the SAC's own check), and checked by `WebAuthn.verify` with UV required. External, so the signature
    /// is calldata as in the SAC.
    function verifyKind1(bytes32 hash, bytes calldata publicKey, bytes calldata sig) external view returns (bool) {
        if (publicKey.length != 64) return false;
        bytes32 qx = bytes32(publicKey[:32]);
        bytes32 qy = bytes32(publicKey[32:]);
        if (sig.length == 64) return P256.verify(hash, bytes32(sig[:32]), bytes32(sig[32:]), qx, qy);
        (bool ok, WebAuthn.WebAuthnAuth calldata auth) = WebAuthn.tryDecodeAuth(sig);
        if (!ok) return false; // the fields of an undecodable `auth` must not be read
        uint256 len = bytes(auth.clientDataJSON).length;
        return
            auth.typeIndex < len && auth.challengeIndex < len && WebAuthn.verify(abi.encodePacked(hash), auth, qx, qy);
    }

    /// @dev `WebAuthn.tryDecodeAuth` and `WebAuthn.verify` alone, without the index check of `verifyKind1`.
    function verifyOpenZeppelin(bytes32 hash, bytes calldata publicKey, bytes calldata sig)
        external
        view
        returns (bool)
    {
        (bool ok, WebAuthn.WebAuthnAuth calldata auth) = WebAuthn.tryDecodeAuth(sig);
        return ok && WebAuthn.verify(abi.encodePacked(hash), auth, bytes32(publicKey[:32]), bytes32(publicKey[32:]));
    }

    /// @dev Whether `P256.verify` and `P256.verifySolidity` agree on the digest an assertion signs, if it decodes.
    function solidityAgrees(bytes calldata publicKey, bytes calldata sig) external view returns (bool) {
        (bool ok, WebAuthn.WebAuthnAuth calldata auth) = WebAuthn.tryDecodeAuth(sig);
        if (!ok) return true;
        bytes32 digest = sha256(abi.encodePacked(auth.authenticatorData, sha256(bytes(auth.clientDataJSON))));
        bytes32 qx = bytes32(publicKey[:32]);
        bytes32 qy = bytes32(publicKey[32:]);
        return P256.verify(digest, auth.r, auth.s, qx, qy) == P256.verifySolidity(digest, auth.r, auth.s, qx, qy);
    }

    /// @dev `ECDSA.tryRecover` accepts only when it recovers `addr` without error, so a zero `addr` never matches.
    function recovers(bytes32 hash, bytes memory sig, address addr) internal pure returns (bool) {
        (address got, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
        return err == ECDSA.RecoverError.NoError && got == addr;
    }

    /// @dev [EL-05] PoP over `reg_msg` per eligibility §2: kind 1 as `verifyKind1`, kind 2 recovers the address from
    /// `reg_msg` itself, kind 3 from its EIP-191 hash. Credentials of another length than §1's are rejected.
    function verifyPop(uint8 kind, bytes memory credential, bytes32 regMsg, bytes memory sig)
        internal
        view
        returns (bool)
    {
        if (kind == 1) return this.verifyKind1(regMsg, credential, sig);
        if (credential.length != 20) return false;
        address addr = address(bytes20(credential));
        if (kind == 2) return recovers(regMsg, sig, addr);
        if (kind == 3) return recovers(MessageHashUtils.toEthSignedMessageHash(regMsg), sig, addr);
        return false;
    }

    function has(P256Case[] memory cases, string memory name, bool valid) internal pure returns (bool) {
        for (uint256 i; i < cases.length; i++) {
            if (keccak256(bytes(cases[i].name)) == keccak256(bytes(name))) return cases[i].valid == valid;
        }
        return false;
    }

    /// @notice [DF-21] Raw P-256 `r‖s`: valid signatures; high s, r or s zero or equal to N, wrong key or hash, a
    /// key off the curve and other lengths are rejected. At the bounds, s = N/2 is accepted and N/2 + 1 is not, and a
    /// key with x >= p is rejected although its reduced point is on the curve. The precompile path and the Solidity
    /// verifier agree.
    function test_p256() public view {
        P256Case[] memory cases = p256Cases(".p256");
        assertGe(cases.length, 17);
        for (uint256 i; i < cases.length; i++) {
            P256Case memory c = cases[i];
            assertEq(this.verifyKind1(c.hash, c.public_key, c.sig), c.valid, c.name);
            if (c.sig.length == 64) {
                (bytes32 r, bytes32 s) = abi.decode(c.sig, (bytes32, bytes32));
                (bytes32 qx, bytes32 qy) = abi.decode(c.public_key, (bytes32, bytes32));
                assertEq(P256.verifySolidity(c.hash, r, s, qx, qy), c.valid, c.name);
            }
        }
        assertTrue(has(cases, "valid", true) && has(cases, "high_s", false));
        assertTrue(has(cases, "s_half_n", true) && has(cases, "s_half_n_plus_1", false));
        assertTrue(has(cases, "small_x_key_zero_hash", true) && has(cases, "key_x_plus_p", false));
    }

    /// @notice [EL-15] WebAuthn assertions: accepted only with UP and UV set, type `webauthn.get` and the hash as
    /// challenge, each rule with a rejecting case; plus OpenZeppelin's further checks and the index bound ([DF-21]).
    /// [DF-22] Trailing bytes or a moved client data leave a valid assertion valid. The Solidity P-256 verifier, the
    /// SAC's path without the precompile, agrees with `P256.verify` on every assertion's digest.
    function test_webauthn() public view {
        P256Case[] memory cases = p256Cases(".webauthn");
        for (uint256 i; i < cases.length; i++) {
            P256Case memory c = cases[i];
            assertEq(this.verifyKind1(c.hash, c.public_key, c.sig), c.valid, c.name);
            assertTrue(this.solidityAgrees(c.public_key, c.sig), c.name);
        }
        assertTrue(has(cases, "valid", true));
        assertTrue(has(cases, "no_user_present", false));
        assertTrue(has(cases, "no_user_verified", false));
        assertTrue(has(cases, "type_webauthn_create", false));
        assertTrue(has(cases, "challenge_of_other_hash", false));
        assertTrue(has(cases, "type_index_max", false) && has(cases, "challenge_index_max", false));
        assertTrue(has(cases, "trailing_bytes", true) && has(cases, "client_data_moved", true));
    }

    /// @notice [DF-21] Review finding M1-3-01: OpenZeppelin v5.7.0 alone accepts the `type_index_max` assertion, so
    /// the SAC must check the indices itself (ADR-0072). Every other case gets the same verdict with or without that
    /// check. If this fails after an OpenZeppelin upgrade, the bug is fixed upstream.
    function test_webauthn_index_check_is_needed() public view {
        P256Case[] memory cases = p256Cases(".webauthn");
        for (uint256 i; i < cases.length; i++) {
            P256Case memory c = cases[i];
            bool wraps = keccak256(bytes(c.name)) == keccak256("type_index_max");
            assertEq(this.verifyOpenZeppelin(c.hash, c.public_key, c.sig), wraps || c.valid, c.name);
        }
    }

    /// @notice [DF-21] secp256k1 `r‖s‖v`: `ECDSA.tryRecover` recovers the signer for v 27 and 28 and fails on high s,
    /// r or s zero, r or s = N, v outside {27, 28} and other lengths; at the bound, s = N/2 recovers and N/2 + 1 does
    /// not. A zero address never matches.
    function test_secp256k1() public view {
        RecoverCase[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                vectors(),
                ".secp256k1",
                "RecoverCase(string name,bytes32 hash,address account,bytes sig,address recovered,bool valid)"
            ),
            (RecoverCase[])
        );
        assertGe(cases.length, 14);
        for (uint256 i; i < cases.length; i++) {
            RecoverCase memory c = cases[i];
            (address got,,) = ECDSA.tryRecover(c.hash, c.sig);
            assertEq(got, c.recovered, c.name);
            assertEq(recovers(c.hash, c.sig, c.account), c.valid, c.name);
        }
    }

    /// @notice [DF-21] EIP-191 `personal_sign` of a 32-byte hash: `toEthSignedMessageHash(bytes32)`, then
    /// `ECDSA.tryRecover`; a signature of the unprefixed hash is rejected.
    function test_eip191() public view {
        Eip191Case[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                vectors(),
                ".eip191",
                "Eip191Case(string name,bytes32 hash,bytes32 eth_signed_hash,address account,bytes sig,address recovered,bool valid)"
            ),
            (Eip191Case[])
        );
        assertGe(cases.length, 5);
        for (uint256 i; i < cases.length; i++) {
            Eip191Case memory c = cases[i];
            assertEq(MessageHashUtils.toEthSignedMessageHash(c.hash), c.eth_signed_hash, c.name);
            (address got,,) = ECDSA.tryRecover(c.eth_signed_hash, c.sig);
            assertEq(got, c.recovered, c.name);
            assertEq(recovers(c.eth_signed_hash, c.sig, c.account), c.valid, c.name);
        }
    }

    /// @notice [EL-05] Valid and invalid PoPs per kind over `reg_msg` (recomputed with `abi.encode`, [DF-17]);
    /// [EL-04] a PoP made for the previous attempt is rejected for every kind.
    function test_pop() public view {
        PopCase[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                vectors(),
                ".pop",
                "PopCase(string name,bytes32 core_instance_id,bytes16 election_id,uint32 attempt_no,string external_id,uint8 kind,bytes credential,bytes32 reg_msg,bytes sig,bool valid)"
            ),
            (PopCase[])
        );
        uint256 validKinds;
        uint256 invalidKinds;
        for (uint256 i; i < cases.length; i++) {
            PopCase memory c = cases[i];
            bytes32 regMsg = keccak256(
                abi.encode(
                    "rayshomar/register/v1",
                    c.core_instance_id,
                    c.election_id,
                    c.attempt_no,
                    c.external_id,
                    c.kind,
                    c.credential
                )
            );
            assertEq(regMsg, c.reg_msg, c.name);
            assertEq(verifyPop(c.kind, c.credential, regMsg, c.sig), c.valid, c.name);
            if (c.valid) validKinds |= 1 << c.kind;
            else invalidKinds |= 1 << c.kind;
        }
        assertEq(validKinds, 0x0e);
        assertEq(invalidKinds, 0x0e);
    }
}
