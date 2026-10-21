# Security Review of the M1-3 Credentials, Signatures and Eligibility Tree

> **Status:** Review report · **Scope:** the M1-3 slice (#22): the OpenZeppelin vendoring and Merkle vectors of #95 and the signature vectors of #96, on `main` at `41be9d6` (`contracts/lib/openzeppelin-contracts`, `test-vectors/generate/merkle/`, `contracts/test/MerkleVectors.t.sol`, `contracts/script/SignatureVectors.s.sol`, `contracts/test/SignatureVectors.t.sol`, `test-vectors/merkle.json`, `test-vectors/signatures.json`), and the implementation of #97 on the issue branch at `fa77f0c` (`protocol/src/credential.rs`, `protocol/src/merkle.rs`, `protocol/src/signature.rs`), checked against [eligibility](../protocols/eligibility.md), [data formats §3.1](../protocols/data-formats.md#31-signature-encodings), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) and [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes) · **Date:** 2026-10-21
>
> Terms and abbreviations: [overview §12](../overview.md#12-notation-and-glossary). This report describes problems and proposes fixes; it changes nothing by itself. Each finding is filed as a `Bug` issue, linked below; a fix that changes a decision becomes an ADR citing the finding ID.

---

## 1. How to read this report

- **IDs:** `M1-3-nn`.
- **Severity, confidence and fix effort** are used as in the [2026-10-11 review §1](2026-10-11-security-ux-review.md#1-how-to-read-this-report).

## 2. Summary

No finding allows a forged signature, PoP or Merkle proof. The Rust verdicts equal OpenZeppelin's on every vector and on every rule compared below, with one exception: OpenZeppelin's `WebAuthn` accepts a `typeIndex` that wraps around 2²⁵⁶, which Rust rejects. Only the key holder can use it, but it breaks [DF-21]'s "accepted exactly when". The other findings are boundary gaps in the vectors and the malleable byte encoding of WebAuthn signatures.

| ID | Severity | Confidence | Item | Issue |
|---|---|---|---|---|
| [M1-3-01](#m1-3-01-openzeppelin-accepts-a-wrapped-typeindex) | Low | Confirmed | OpenZeppelin `WebAuthn` accepts a wrapped `typeIndex` that `protocol::signature` rejects | #99 |
| [M1-3-02](#m1-3-02-signature-vectors-have-no-boundary-cases) | Low | Confirmed | Signature vectors have no boundary cases and skip the Solidity P-256 verifier for WebAuthn | #100 |
| [M1-3-03](#m1-3-03-the-webauthn-signature-encoding-is-malleable) | Info | Confirmed | The bytes of a WebAuthn `sig` are malleable without the key | #101 |

## 3. What was checked

- **Independence of the vectors.** `merkle.json` is produced by `@openzeppelin/merkle-tree` 1.0.8 and `@metamask/abi-utils` (pinned in `package.json`), `signatures.json` by Foundry cheatcodes only (`vm.signP256`, `vm.sign`, the EIP-191 hash written out); neither calls the Rust code. `MerkleVectors.t.sol` and `SignatureVectors.t.sol` recompute every leaf, root verdict, `reg_msg` and signature verdict with the vendored OpenZeppelin v5.7.0 (`MerkleProof`, `P256`, `WebAuthn`, `ECDSA.tryRecover`, `MessageHashUtils`); the Rust suites read the same files. `forge test` (22 tests) and `cargo test -p protocol` (37 tests) pass. Gaps: M1-3-02.
- **P-256 ([DF-21]).** `verify_p256` takes 64 bytes as raw `r‖s` and anything else as WebAuthn, as `verifyKind1` does; an encoded assertion is at least `0xc0` bytes, so the forms cannot overlap. `P256Signature::from_slice` rejects r or s = 0 or ≥ n, and `normalize_s().is_none()` keeps s ≤ ⌊n/2⌋, which is OpenZeppelin's `HALF_N`. `p256_key` rejects coordinates ≥ *p*, points off the curve and the all-zero encoding, as `isValidPublicKey` does. Both reduce the 32-byte digest mod n; an identity result fails in both. The precompile path is only reached after OpenZeppelin's own range and key checks.
- **WebAuthn ([EL-15]).** `WebAuthnAuth::decode` reproduces `tryDecodeAuth` (minimum `0xc0`, offset ≤ len − 32, length ≤ len − offset − 32, no overflow). The flag checks (UP, UV, BS only with BE), the 37-byte minimum of the authenticator data, the unpadded base64url challenge and the `sha256(authenticatorData ‖ sha256(clientDataJSON))` digest match. The challenge comparison agrees for every index, since OpenZeppelin's `Bytes.slice` clamps with `saturatingAdd`. The type comparison does not: M1-3-01. Origin, RP ID and signature counter are not checked by either, as ADR-0066 decides.
- **secp256k1 and EIP-191.** `recover` accepts only 65 bytes with v ∈ {27, 28}, rejects r or s = 0 or ≥ n and s > n/2, and filters the zero address, as `tryRecover` and `ecrecover` do; OpenZeppelin v5.7.0's `tryRecover(bytes)` has no 64-byte (EIP-2098) form. `eth_signed_message_hash` equals `toEthSignedMessageHash(bytes32)`.
- **PoP binding ([EL-04], [EL-05]).** `reg_msg` binds the Core instance, the election, `attempt_no`, `external_id`, the kind and the credential; the vectors reject a PoP of the previous attempt and of another external ID for every kind. Kinds 2 and 3 sign different hashes of different `reg_msg`s (the kind is inside), and both cross-kind cases are rejected. The role is not in `reg_msg`; a voter's PoP could only be reused for the same person's authority role, which needs a one-time token whose issuer can register a key of its own anyway, and [KG-07] covers that substitution. `Credential::new` and `verify_pop` reject other lengths, points off the curve and the zero address; a zero address never matches, because `recover` never returns it.
- **Merkle tree ([EL-10]).** Leaves are `keccak256(keccak256(abi.encode(…)))`, so a leaf is the hash of 32 bytes and an inner node the hash of 64: an inner node cannot pass as a leaf while the leaf is recomputed from its fields, which `EligibilityProof::verify` and SAC step 1 ([contracts §3](../../contracts/Design.md#3-sac-smart-account-contract)) do. `verify_proof` itself takes any `B256` as a leaf, like `MerkleProof.verify`; callers must not pass a leaf taken from untrusted input. Pairs are hashed sorted (`commutativeKeccak256`), so a proof carries no direction bits and a leaf has one proof per tree. Odd sizes, the single-leaf tree (empty proof, root = leaf) and order independence match the vectors; the empty tree is refused by both. Duplicate leaves give identical bytes, so their order cannot change the root; [EL-01] excludes them anyway.
- **SPK fingerprint ([KG-07]).** 128 bits of a tagged keccak256 over kind and credential. An attacker must match an honest authority's fingerprint, a second preimage: about 2¹²⁸ work, 2¹²⁸/*n* against any of *n* parties. Collisions (2⁶⁴) do not help, as both keys would be the attacker's. The format stays **Proposed**. Agents should ask authorities to compare all 32 digits, not the first groups only.
- **wasm32, untrusted input, dependencies.** `cargo check --target wasm32-unknown-unknown -p protocol` passes, with no `getrandom` in the tree. Every slice and index in `signature.rs` is bounds-checked or uses `get`; malformed signatures, keys and credentials return `false` or an error, never panic. `MerkleTree::proof` panics on an out-of-range index, as documented; it takes Core's own index, not input. The new crates are RustCrypto `p256` 0.13.2 and `k256` 0.13.4 (default features off, `ecdsa` only), `sha2` 0.10.9 and `base64` 0.22.1; verification runs on public data, so constant time does not matter. `cargo audit` was not run.

## 4. Findings

### M1-3-01 OpenZeppelin accepts a wrapped typeIndex

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc, contracts, test |

**Affected:** `contracts/lib/openzeppelin-contracts/contracts/utils/cryptography/WebAuthn.sol` (`_validateExpectedTypeHash`), `protocol/src/signature.rs` (`client_data_has`), the SAC (#29, #30); [DF-21], [EL-15]. **Issue:** #99.

- `_validateExpectedTypeHash` checks `gt(len, add(typeIndex, 20))` in assembly. For `typeIndex` ≥ 2²⁵⁶ − 20 the sum wraps, and `mload` reads up to 20 bytes before the client data: the low bytes of its length word.
- With `typeIndex` = 2²⁵⁶ − 1, a 290-byte (`0x122`) client data starting `type":"webauthn.get"` passes: the leading `"` is the length byte `0x22`. A Foundry PoC signed with the vectors' P-256 key returns `true` from `tryDecodeAuth` and `WebAuthn.verify` with UV required; `verify_p256` returns `false` on the same bytes.

No forgery follows: browsers start the client data with `{"type":`, so only the key holder can produce such an assertion. But a voter can make a UserOp the SAC accepts while Core-API, the CLI and the verifiers reject the same signature, against [DF-21]. **Fix (owner decision):** the SAC rejects `typeIndex` and `challengeIndex` ≥ `clientDataJSON.length` before calling `WebAuthn.verify`, and DF-21 states that rule; add a vector with `typeIndex` = 2²⁵⁶ − 1. Consider reporting it to OpenZeppelin.

### M1-3-02 Signature vectors have no boundary cases

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | test |

**Affected:** `contracts/script/SignatureVectors.s.sol`, `contracts/test/SignatureVectors.t.sol`, `test-vectors/signatures.json`, `protocol/src/credential.rs` (tests); [DF-21]. **Issue:** #100.

- P-256: no s = ⌊n/2⌋ (accepted) or ⌊n/2⌋ + 1 (rejected); `high_s` uses n − s of a random s. No key with a coordinate ≥ *p*; the Rust unit test sets x = `0xff…ff`, which is off the curve anyway, so the range check is never isolated.
- secp256k1: no s = n and no s at the n/2 boundary.
- WebAuthn: no index near 2²⁵⁶ (M1-3-01), no trailing bytes or moved offsets (M1-3-03).
- `test_webauthn` checks verdicts through `P256.verify` only, which takes the precompile when the test EVM has one; `verifySolidity`, the SAC's path on chains without it ([BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes)), is checked for raw signatures only.

An off-by-one in a low-*s* or range check would pass every vector. **Fix:** add these cases to the Foundry generator and check WebAuthn digests with `verifySolidity` too.

### M1-3-03 The WebAuthn signature encoding is malleable

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

**Affected:** [data formats §3.1](../protocols/data-formats.md#31-signature-encodings), `WebAuthn.tryDecodeAuth`, `protocol/src/signature.rs` (`WebAuthnAuth::decode`); [DF-21]. **Issue:** #101.

Both decoders only bound-check offsets and lengths. Anyone, without the key, can append bytes, move `clientDataJSON` and repoint its offset, or change the padding of a valid kind-1 WebAuthn `sig`; `challengeIndex` and `typeIndex` are not signed either. The `webauthn.valid` vector with trailing bytes verifies in Foundry and Rust, and with its client data moved in Rust. Raw P-256 and secp256k1 signatures are not malleable (low *s*). Nothing is affected today: `userOpHash` and the receipt exclude the signature. **Fix (owner decision):** state in §3.1 that the bytes of a WebAuthn `sig` are not unique and that nothing may be keyed on them, or require the canonical layout in Rust and the SAC.
