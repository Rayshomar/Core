// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script, console} from "forge-std/Script.sol";

/// @notice Generates the cases of test-vectors/signatures.json: signatures by P-256 (raw and WebAuthn), secp256k1
/// and EIP-191 keys, and proofs of possession over `reg_msg` ([DF-21], [EL-04], [EL-05], [EL-15]). Signs only with
/// Foundry's cheatcodes (`vm.signP256`, `vm.sign`), with deterministic named keys, and never calls OpenZeppelin: each
/// case's `valid` (and `recovered`) is the intended verdict, which test/SignatureVectors.t.sol checks against the
/// vendored OpenZeppelin libraries. Logs one line `<section> <case JSON>` per case; run it through
/// script/signature-vectors.sh, which assembles the file.
contract SignatureVectors is Script {
    /// @dev Order of the P-256 group, and its half: OpenZeppelin's `P256` accepts only 0 < s <= HALF_N.
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    /// @dev Order of the secp256k1 group.
    uint256 internal constant K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Inputs of reg_msg, as in script/encoding-vectors.sh.
    bytes32 internal constant CORE_INSTANCE_ID = keccak256("rayshomar/vectors/core-instance");
    bytes16 internal constant ELECTION_ID = 0x0192f4a87b3c7d2e8f1a3b4c5d6e7f80;
    string internal constant ORIGIN = "https://vote.rayshomar.example";

    uint256 internal p256Key;
    uint256 internal p256Other;
    uint256 internal k1Key;
    uint256 internal k1Other;
    uint256 internal eoaKey;

    function run() external {
        p256Key = key("p256", P256_N);
        p256Other = key("p256-other", P256_N);
        k1Key = key("secp256k1", K1_N);
        k1Other = key("secp256k1-other", K1_N);
        eoaKey = key("eoa", K1_N);

        keys();
        p256();
        webauthn();
        secp256k1();
        eip191();
        pop();
    }

    // --- Helpers ---------------------------------------------------------------------------------------------------

    /// @dev A deterministic private key, named by what it stands for.
    function key(string memory name, uint256 order) internal pure returns (uint256 k) {
        k = uint256(keccak256(bytes(string.concat("rayshomar/vectors/key/", name)))) % order;
        require(k != 0, name);
    }

    function hashOf(string memory name) internal pure returns (bytes32) {
        return keccak256(bytes(string.concat("rayshomar/vectors/hash/", name)));
    }

    function pub(uint256 pk) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        return abi.encodePacked(x, y);
    }

    /// @dev A P-256 signature of the 32-byte digest itself, normalized to low s.
    function signP256(uint256 pk, bytes32 digest) internal pure returns (bytes32 r, bytes32 s) {
        (r, s) = vm.signP256(pk, digest);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
    }

    function rawP256(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = signP256(pk, digest);
        return abi.encodePacked(r, s);
    }

    /// @dev `r‖s‖v`, 65 bytes; `vm.sign` returns low s and v in {27, 28}.
    function signK1(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev EIP-191 `personal_sign` hash of a 32-byte message, computed here rather than with OpenZeppelin.
    function ethHash(bytes32 h) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
    }

    /// @dev The first `n` bytes of `b`.
    function prefix(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i; i < n; i++) {
            out[i] = b[i];
        }
    }

    /// @dev Replaces the s word (bytes 32-63) of `r‖s…` with N - s.
    function highS(bytes memory sig, uint256 order) internal pure returns (bytes memory out) {
        out = bytes.concat(sig);
        uint256 s;
        assembly ("memory-safe") {
            s := mload(add(out, 0x40))
        }
        s = order - s;
        assembly ("memory-safe") {
            mstore(add(out, 0x40), s)
        }
    }

    function regMsg(uint32 attemptNo, string memory externalId, uint8 kind, bytes memory credential)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode("rayshomar/register/v1", CORE_INSTANCE_ID, ELECTION_ID, attemptNo, externalId, kind, credential)
        );
    }

    function emitCase(string memory section, string memory json) internal pure {
        console.log(string.concat(section, " ", json));
    }

    // --- WebAuthn assertions ---------------------------------------------------------------------------------------

    /// @dev An assertion's parts before signing.
    struct Assertion {
        bytes authenticatorData;
        string clientDataJSON;
        uint256 challengeIndex;
        uint256 typeIndex;
    }

    /// @dev Base64url without padding, as WebAuthn clients write the challenge.
    function b64url(bytes32 h) internal pure returns (string memory) {
        bytes memory b = bytes(vm.toBase64URL(abi.encodePacked(h)));
        uint256 n = b.length;
        while (n > 0 && b[n - 1] == "=") n--;
        return string(prefix(b, n));
    }

    /// @dev rpIdHash ‖ flags ‖ signCount (37 bytes).
    function authData(bytes1 flags) internal pure returns (bytes memory) {
        return abi.encodePacked(sha256("vote.rayshomar.example"), flags, uint32(1));
    }

    /// @dev `{"type":…,"challenge":…,"origin":…,"crossOrigin":false}` with the indices of its type and challenge.
    function assertion(bytes1 flags, string memory typ, string memory challenge)
        internal
        pure
        returns (Assertion memory a)
    {
        string memory head = string.concat('{"type":"', typ, '",');
        a.authenticatorData = authData(flags);
        a.clientDataJSON =
            string.concat(head, '"challenge":"', challenge, '","origin":"', ORIGIN, '","crossOrigin":false}');
        a.challengeIndex = bytes(head).length;
        a.typeIndex = 1;
    }

    /// @dev The usual assertion: UP and UV set, `webauthn.get`, the challenge of `h`.
    function assertion(bytes32 h) internal pure returns (Assertion memory) {
        return assertion(0x05, "webauthn.get", b64url(h));
    }

    function assertionDigest(Assertion memory a) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(a.authenticatorData, sha256(bytes(a.clientDataJSON))));
    }

    /// @dev [DF-21] The kind-1 WebAuthn form: the fields of OpenZeppelin's `WebAuthn.WebAuthnAuth` ABI-encoded as a
    /// tuple, which is what `WebAuthn.tryDecodeAuth` reads.
    function encode(bytes32 r, bytes32 s, Assertion memory a) internal pure returns (bytes memory) {
        return abi.encode(r, s, a.challengeIndex, a.typeIndex, a.authenticatorData, a.clientDataJSON);
    }

    function sign(uint256 pk, Assertion memory a) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = signP256(pk, assertionDigest(a));
        return encode(r, s, a);
    }

    // --- Sections --------------------------------------------------------------------------------------------------

    function keyCase(string memory name, uint256 pk, bytes memory publicKey) internal {
        string memory o = string.concat("keys.", name);
        vm.serializeString(o, "name", name);
        vm.serializeBytes32(o, "private_key", bytes32(pk));
        emitCase("keys", vm.serializeBytes(o, "public", publicKey));
    }

    /// @dev The keys, so other suites can sign with them; `public` is P-256 `x‖y` or the 20-byte address.
    function keys() internal {
        keyCase("p256", p256Key, pub(p256Key));
        keyCase("p256_other", p256Other, pub(p256Other));
        keyCase("secp256k1", k1Key, abi.encodePacked(vm.addr(k1Key)));
        keyCase("secp256k1_other", k1Other, abi.encodePacked(vm.addr(k1Other)));
        keyCase("eoa", eoaKey, abi.encodePacked(vm.addr(eoaKey)));
    }

    /// @dev A kind-1 signature over `hash` by `publicKey`: raw `r‖s` or a WebAuthn assertion ([DF-21]).
    function p256Case(
        string memory section,
        string memory name,
        bytes32 h,
        bytes memory publicKey,
        bytes memory sig,
        bool valid
    ) internal {
        string memory o = string.concat(section, ".", name);
        vm.serializeString(o, "name", name);
        vm.serializeBytes32(o, "hash", h);
        vm.serializeBytes(o, "public_key", publicKey);
        vm.serializeBytes(o, "sig", sig);
        emitCase(section, vm.serializeBool(o, "valid", valid));
    }

    function p256() internal {
        bytes32 h = hashOf("1");
        bytes memory pk = pub(p256Key);
        bytes memory sig = rawP256(p256Key, h);
        (bytes32 r, bytes32 s) = abi.decode(sig, (bytes32, bytes32));
        bytes memory offCurve = bytes.concat(pk);
        offCurve[63] ^= 0x01;

        p256Case("p256", "valid", h, pk, sig, true);
        p256Case("p256", "valid_other_hash", hashOf("2"), pk, rawP256(p256Key, hashOf("2")), true);
        p256Case("p256", "high_s", h, pk, highS(sig, P256_N), false);
        p256Case("p256", "r_zero", h, pk, abi.encodePacked(bytes32(0), s), false);
        p256Case("p256", "s_zero", h, pk, abi.encodePacked(r, bytes32(0)), false);
        p256Case("p256", "r_equals_n", h, pk, abi.encodePacked(P256_N, s), false);
        p256Case("p256", "s_equals_n", h, pk, abi.encodePacked(r, P256_N), false);
        p256Case("p256", "wrong_key", h, pub(p256Other), sig, false);
        p256Case("p256", "wrong_hash", hashOf("2"), pk, sig, false);
        p256Case("p256", "key_not_on_curve", h, offCurve, sig, false);
        p256Case("p256", "sig_63_bytes", h, pk, prefix(sig, 63), false);
        // Not 64 bytes, so read as a WebAuthn assertion, which it is not.
        p256Case("p256", "sig_65_bytes", h, pk, bytes.concat(sig, hex"1b"), false);
        p256Case("p256", "sig_empty", h, pk, "", false);
    }

    function webauthnCase(
        string memory name,
        bytes32 h,
        bytes memory publicKey,
        Assertion memory a,
        bytes memory sig,
        bool valid
    ) internal {
        string memory o = string.concat("webauthn.", name);
        vm.serializeBytes(o, "authenticator_data", a.authenticatorData);
        // Base64, decoded by signature-vectors.sh: serializeString would parse the JSON text into an object.
        vm.serializeString(o, "client_data_json", vm.toBase64(a.clientDataJSON));
        p256Case("webauthn", name, h, publicKey, sig, valid);
    }

    /// @dev A case over `hashOf("1")` and the main P-256 key, signed as assembled.
    function webauthnSigned(string memory name, Assertion memory a, bool valid) internal {
        webauthnCase(name, hashOf("1"), pub(p256Key), a, sign(p256Key, a), valid);
    }

    function webauthn() internal {
        webauthnValid();
        webauthnRules();
        webauthnEncoding();
    }

    function webauthnValid() internal {
        bytes32 h = hashOf("1");
        webauthnSigned("valid", assertion(h), true);
        webauthnSigned("valid_backed_up", assertion(0x1d, "webauthn.get", b64url(h)), true); // UP, UV, BE, BS
        webauthnSigned("valid_backup_eligible", assertion(0x0d, "webauthn.get", b64url(h)), true); // UP, UV, BE

        // The checks find type and challenge by index, not by parsing the JSON: other orders are valid.
        Assertion memory reordered;
        string memory head = string.concat('{"challenge":"', b64url(h), '",');
        reordered.authenticatorData = authData(0x05);
        reordered.clientDataJSON =
            string.concat(head, '"type":"webauthn.get","origin":"', ORIGIN, '","crossOrigin":false}');
        reordered.challengeIndex = 1;
        reordered.typeIndex = bytes(head).length;
        webauthnSigned("valid_fields_reordered", reordered, true);
    }

    function webauthnRules() internal {
        bytes32 h = hashOf("1");
        // [EL-15] One rejecting case per rule.
        webauthnSigned("no_user_present", assertion(0x04, "webauthn.get", b64url(h)), false);
        webauthnSigned("no_user_verified", assertion(0x01, "webauthn.get", b64url(h)), false);
        webauthnSigned("type_webauthn_create", assertion(0x05, "webauthn.create", b64url(h)), false);
        webauthnSigned("challenge_of_other_hash", assertion(hashOf("2")), false);

        // Further OpenZeppelin checks, mirrored (Proposed in [DF-21]).
        webauthnSigned("backup_state_without_eligible", assertion(0x15, "webauthn.get", b64url(h)), false); // no BE
        webauthnSigned("challenge_padded", assertion(0x05, "webauthn.get", string.concat(b64url(h), "=")), false);
        Assertion memory a = assertion(h);
        a.challengeIndex -= 1;
        webauthnSigned("wrong_challenge_index", a, false);
        a = assertion(h);
        a.typeIndex = 0;
        webauthnSigned("wrong_type_index", a, false);
        a = assertion(h);
        a.authenticatorData = prefix(a.authenticatorData, 36);
        webauthnSigned("authenticator_data_36_bytes", a, false);
    }

    function webauthnEncoding() internal {
        bytes32 h = hashOf("1");
        bytes memory pk = pub(p256Key);
        Assertion memory a = assertion(h);
        bytes memory sig = sign(p256Key, a);
        (bytes32 r, bytes32 s) = signP256(p256Key, assertionDigest(a));
        webauthnCase("high_s", h, pk, a, encode(r, bytes32(P256_N - uint256(s)), a), false);
        webauthnCase("wrong_key", h, pub(p256Other), a, sig, false);
        Assertion memory tampered = assertion(h);
        tampered.clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', b64url(h), '","origin":"https://evil.example","crossOrigin":false}'
        );
        webauthnCase("client_data_changed_after_signing", h, pk, tampered, encode(r, s, tampered), false);
        // abi.encode of the struct itself starts with an offset word, which tryDecodeAuth does not expect.
        webauthnCase("encoded_with_offset_word", h, pk, a, bytes.concat(bytes32(uint256(0x20)), sig), false);
        webauthnCase("encoding_truncated", h, pk, a, prefix(sig, sig.length - 32), false);
    }

    /// @dev A 65-byte signature over `hash` checked against `addr`; `recovered` is what recovery yields, the zero
    /// address when it fails.
    function recoverCase(
        string memory section,
        string memory name,
        bytes32 h,
        address addr,
        bytes memory sig,
        address recovered
    ) internal {
        string memory o = string.concat(section, ".", name);
        vm.serializeString(o, "name", name);
        vm.serializeBytes32(o, "hash", h);
        if (keccak256(bytes(section)) == keccak256("eip191")) vm.serializeBytes32(o, "eth_signed_hash", ethHash(h));
        vm.serializeAddress(o, "account", addr);
        vm.serializeBytes(o, "sig", sig);
        vm.serializeAddress(o, "recovered", recovered);
        emitCase(section, vm.serializeBool(o, "valid", recovered != address(0) && recovered == addr));
    }

    /// @dev The first hash `hashOf("k1-<i>")` whose signature by `pk` has the given v.
    function hashWithV(uint256 pk, uint8 v) internal pure returns (bytes32 h) {
        for (uint256 i;; i++) {
            h = hashOf(string.concat("k1-", vm.toString(i)));
            (uint8 got,,) = vm.sign(pk, h);
            if (got == v) return h;
        }
    }

    function secp256k1() internal {
        address signer = vm.addr(k1Key);
        bytes32 h = hashWithV(k1Key, 27);
        bytes32 h28 = hashWithV(k1Key, 28);
        bytes memory sig = signK1(k1Key, h);
        (bytes32 r, bytes32 s) = abi.decode(prefix(sig, 64), (bytes32, bytes32));
        bytes memory flipped = highS(sig, K1_N);
        flipped[64] = bytes1(55 - uint8(sig[64])); // the other v, so ecrecover alone would accept it

        recoverCase("secp256k1", "valid_v27", h, signer, sig, signer);
        recoverCase("secp256k1", "valid_v28", h28, signer, signK1(k1Key, h28), signer);
        recoverCase("secp256k1", "high_s", h, signer, flipped, address(0));
        recoverCase("secp256k1", "r_zero", h, signer, abi.encodePacked(bytes32(0), s, uint8(27)), address(0));
        recoverCase("secp256k1", "s_zero", h, signer, abi.encodePacked(r, bytes32(0), uint8(27)), address(0));
        recoverCase("secp256k1", "r_equals_n", h, signer, abi.encodePacked(K1_N, s, uint8(27)), address(0));
        recoverCase("secp256k1", "v_0", h, signer, abi.encodePacked(r, s, uint8(0)), address(0));
        recoverCase("secp256k1", "v_1", h, signer, abi.encodePacked(r, s, uint8(1)), address(0));
        recoverCase("secp256k1", "v_29", h, signer, abi.encodePacked(r, s, uint8(29)), address(0));
        recoverCase("secp256k1", "wrong_address", h, vm.addr(k1Other), sig, signer);
        recoverCase("secp256k1", "wrong_hash", hashOf("2"), signer, sig, ecrecover(hashOf("2"), 27, r, s));
        recoverCase("secp256k1", "sig_64_bytes", h, signer, prefix(sig, 64), address(0));
        recoverCase("secp256k1", "sig_66_bytes", h, signer, bytes.concat(sig, hex"00"), address(0));
        // Recovery fails with the zero address, which must not match a zero credential.
        recoverCase("secp256k1", "zero_address", h, address(0), abi.encodePacked(bytes32(0), s, uint8(27)), address(0));
    }

    function eip191() internal {
        address signer = vm.addr(eoaKey);
        bytes32 h = hashOf("1");
        bytes memory sig = signK1(eoaKey, ethHash(h));
        bytes memory flipped = highS(sig, K1_N);
        flipped[64] = bytes1(55 - uint8(sig[64]));
        bytes memory unprefixed = signK1(eoaKey, h);
        (bytes32 ur, bytes32 us) = abi.decode(prefix(unprefixed, 64), (bytes32, bytes32));

        recoverCase("eip191", "valid", h, signer, sig, signer);
        recoverCase(
            "eip191",
            "signed_without_prefix",
            h,
            signer,
            unprefixed,
            ecrecover(ethHash(h), uint8(unprefixed[64]), ur, us)
        );
        recoverCase("eip191", "high_s", h, signer, flipped, address(0));
        recoverCase("eip191", "wrong_address", h, vm.addr(k1Key), sig, signer);
        recoverCase("eip191", "sig_64_bytes", h, signer, prefix(sig, 64), address(0));
    }

    struct Reg {
        uint32 attemptNo;
        string externalId;
        uint8 kind;
        bytes credential;
    }

    /// @dev A PoP `sig` checked against the `reg_msg` of `reg`.
    function popCase(string memory name, Reg memory reg, bytes memory sig, bool valid) internal {
        string memory o = string.concat("pop.", name);
        vm.serializeString(o, "name", name);
        vm.serializeBytes32(o, "core_instance_id", CORE_INSTANCE_ID);
        vm.serializeBytes(o, "election_id", abi.encodePacked(ELECTION_ID));
        vm.serializeUint(o, "attempt_no", reg.attemptNo);
        vm.serializeString(o, "external_id", reg.externalId);
        vm.serializeUint(o, "kind", reg.kind);
        vm.serializeBytes(o, "credential", reg.credential);
        vm.serializeBytes32(o, "reg_msg", regMsg(reg.attemptNo, reg.externalId, reg.kind, reg.credential));
        vm.serializeBytes(o, "sig", sig);
        emitCase("pop", vm.serializeBool(o, "valid", valid));
    }

    function m(Reg memory reg) internal pure returns (bytes32) {
        return regMsg(reg.attemptNo, reg.externalId, reg.kind, reg.credential);
    }

    function pop() internal {
        // Kind 1: raw P-256 or a WebAuthn assertion whose challenge is reg_msg.
        Reg memory k1 = Reg(1, "voter-0001", 1, pub(p256Key));
        Reg memory k1Next = Reg(2, "voter-0001", 1, pub(p256Key));
        popCase("kind1_raw", k1, rawP256(p256Key, m(k1)), true);
        popCase("kind1_webauthn", k1, sign(p256Key, assertion(m(k1))), true);
        popCase("kind1_raw_previous_attempt", k1Next, rawP256(p256Key, m(k1)), false);
        popCase("kind1_webauthn_previous_attempt", k1Next, sign(p256Key, assertion(m(k1))), false);
        popCase(
            "kind1_webauthn_no_user_verified", k1, sign(p256Key, assertion(0x01, "webauthn.get", b64url(m(k1)))), false
        );
        Reg memory k1Foreign = Reg(1, "voter-0001", 1, pub(p256Other));
        popCase("kind1_signed_by_other_key", k1Foreign, rawP256(p256Key, m(k1Foreign)), false);
        Reg memory k1Short = Reg(1, "voter-0001", 1, prefix(pub(p256Key), 63));
        popCase("kind1_credential_63_bytes", k1Short, rawP256(p256Key, m(k1Short)), false);

        // Kind 2: recovers the credential address from reg_msg itself.
        Reg memory k2 = Reg(1, "authority-01", 2, abi.encodePacked(vm.addr(k1Key)));
        Reg memory k2Next = Reg(2, "authority-01", 2, abi.encodePacked(vm.addr(k1Key)));
        Reg memory k2OtherId = Reg(1, "authority-02", 2, abi.encodePacked(vm.addr(k1Key)));
        Reg memory k2AsKind3 = Reg(1, "authority-01", 3, abi.encodePacked(vm.addr(k1Key)));
        popCase("kind2", k2, signK1(k1Key, m(k2)), true);
        popCase("kind2_previous_attempt", k2Next, signK1(k1Key, m(k2)), false);
        popCase("kind2_other_external_id", k2OtherId, signK1(k1Key, m(k2)), false);
        popCase("kind2_with_eip191_prefix", k2, signK1(k1Key, ethHash(m(k2))), false);
        popCase("kind2_signed_for_kind3", k2, signK1(k1Key, m(k2AsKind3)), false);
        popCase("kind2_high_s", k2, highS(signK1(k1Key, m(k2)), K1_N), false);

        // Kind 3: EIP-191 personal_sign of the 32-byte reg_msg.
        Reg memory k3 = Reg(1, "voter-0002", 3, abi.encodePacked(vm.addr(eoaKey)));
        Reg memory k3Next = Reg(2, "voter-0002", 3, abi.encodePacked(vm.addr(eoaKey)));
        Reg memory k3OtherId = Reg(1, "voter-0003", 3, abi.encodePacked(vm.addr(eoaKey)));
        Reg memory k3AsKind2 = Reg(1, "voter-0002", 2, abi.encodePacked(vm.addr(eoaKey)));
        popCase("kind3", k3, signK1(eoaKey, ethHash(m(k3))), true);
        popCase("kind3_previous_attempt", k3Next, signK1(eoaKey, ethHash(m(k3))), false);
        popCase("kind3_other_external_id", k3OtherId, signK1(eoaKey, ethHash(m(k3))), false);
        popCase("kind3_without_eip191_prefix", k3, signK1(eoaKey, m(k3)), false);
        popCase("kind3_signed_for_kind2", k3, signK1(eoaKey, ethHash(m(k3AsKind2))), false);
        Reg memory k3Padded = Reg(1, "voter-0002", 3, abi.encode(vm.addr(eoaKey)));
        popCase("kind3_credential_32_bytes", k3Padded, signK1(eoaKey, ethHash(m(k3Padded))), false);
    }
}
