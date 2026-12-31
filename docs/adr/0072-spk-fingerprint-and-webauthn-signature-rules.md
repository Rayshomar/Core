# ADR-0072: Adopt the SPK fingerprint format and bound WebAuthn indices and signature bytes

- **Status:** Accepted
- **Date:** 2026-10-21
- **Deciders:** Rayshomar-Core maintainers (owner's decisions on !25 and #99–#101)
- **Refines:** [ADR-0066](0066-cryptographic-building-blocks.md) point 1 (the SAC checks the WebAuthn indices itself, on top of the vendored OpenZeppelin library); [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent) (the format of the SPK fingerprint authorities compare, [KG-07])

## Context

The M1-3 slice (#22) implemented credentials, signature and PoP verification and the eligibility tree in `protocol`. Its [security review](../reviews/2026-10-21-m1-3-eligibility.md) and the implementation left four points for the owner:

- **SPK fingerprint.** [KG-07] requires each authority's agent to show all parties' SPK fingerprints before DKG round 0, but no format was fixed. #97 proposed `rayshomar/spk-fingerprint/v1`: the first 16 bytes of a tagged keccak256 over the kind and the credential, shown as 32 hex digits. The review found 128 bits enough: a substitute key must match an honest authority's fingerprint (a second preimage, about 2¹²⁸ work), and collisions do not help.
- **M1-3-01** (#99): OpenZeppelin v5.7.0's `WebAuthn._validateExpectedTypeHash` checks `len > typeIndex + 20` without overflow. With `typeIndex` = 2²⁵⁶ − 1 it reads the last byte of the client data's length word, so a 290-byte client data starting `type":"webauthn.get"` passes. Only the key holder can sign such an assertion (browsers start the client data with `{"type":`), but the SAC would accept a UserOp that Core-API, the CLI and the verifiers reject, against [DF-21]. Options: a check in the SAC before `WebAuthn.verify`, or a patch of the vendored library.
- **M1-3-03** (#101): both decoders only bound-check offsets and lengths, so anyone can append bytes to a valid kind-1 WebAuthn `sig`, move its client data and repoint the offset, or change padding, without the key. Nothing keys on the signature today (`userOpHash` and the receipt exclude it). Options: state that the bytes are not unique, or require the canonical `abi.encode` layout in Rust and the SAC.
- **M1-3-02** (#100): the signature vectors had no boundary cases (s at n/2, a coordinate ≥ *p*, indices near 2²⁵⁶, re-encoded assertions), and WebAuthn digests were not checked with the Solidity P-256 verifier, the SAC's path on chains without the precompile.

## Decision

1. **The SPK fingerprint format is adopted.** It is the first 16 bytes of `keccak256(abi.encode("rayshomar/spk-fingerprint/v1", uint8 kind, bytes credential))`, shown as 32 lowercase hex digits in eight groups of four. It is never signed or put on chain. The agent asks authorities to compare all 32 digits, not only the first groups.
2. **WebAuthn indices are below the client data length.** A kind-1 WebAuthn assertion is accepted only if `typeIndex` and `challengeIndex` are both below the length of `clientDataJSON`. The SAC checks this after `WebAuthn.tryDecodeAuth` succeeds and before `WebAuthn.verify`; the vendored OpenZeppelin library stays unpatched. Rust already rejects such indices, so DF-21's "accepted exactly when" holds again.
3. **The bytes of a WebAuthn signature are not unique.** Rust and the SAC keep accepting the re-encodings of a valid assertion that `WebAuthn.tryDecodeAuth` accepts. No part identifies, deduplicates or detects replays of a signed message by a credential's `sig`; it uses the signed hash (`userOpHash`, `reg_msg`, …), the receipt or the board entry instead.
4. **Boundary vectors.** The Foundry signature vectors gain the cases of M1-3-02, and the Foundry suite checks every WebAuthn digest with `P256.verifySolidity` too. The owner waived the separate conformance MR: the vectors land in !25, with the implementation they test.

## Consequences

- **Positive:** the SAC and the Rust verifiers agree on every assertion again; the fingerprint authorities compare has one form in every agent; nothing can be built on bytes a bundler can change; an off-by-one in a low-*s* or range check now fails a vector.
- **Negative:** the SAC carries a check of its own beyond the OpenZeppelin library, and a test (`test_webauthn_index_check_is_needed`) fails once OpenZeppelin fixes the bug, so the check can then be reviewed.
- **Follow-ups:** the owner decides whether to report M1-3-01 to OpenZeppelin.

## Implementation impact

- **Docs and requirements:** [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation) (the `spk-fingerprint/v1` row is no longer **Proposed**) and [§3.1](../protocols/data-formats.md#31-signature-encodings) (the index rule in the WebAuthn row; adds **[DF-22]**); [key generation §4](../protocols/key-generation.md#4-message-transport) (the fingerprint format next to [KG-07]); [contracts/Design.md §3](../../contracts/Design.md#3-sac-smart-account-contract) (SAC step 3); [CLI design §2.1](../../cli/Design.md#21-dkg-and-local-storage) (agent loop); status line of ADR-0066.
- **Built code affected:** none. `protocol::signature` already rejects out-of-range indices and accepts the re-encodings; its rustdoc now says so. `protocol::credential::Credential::fingerprint` loses its **Proposed** note.
- **Migration:** none; no SAC is deployed and no fingerprint is stored.
- **Criticality:** security-critical ([DF-21], [EL-15], [KG-07]); conformance vectors in `test-vectors/signatures.json`.
- **Order:** with !25 (M1); the SAC check lands with #29 and #30 (M2).

## Related

- [ADR-0066](0066-cryptographic-building-blocks.md), [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent), [BA-12](Base_Architecture.md#ba-12-signature-schemes), [M1-3 review](../reviews/2026-10-21-m1-3-eligibility.md)
- [Data formats](../protocols/data-formats.md), [key generation](../protocols/key-generation.md), [contracts/Design.md](../../contracts/Design.md)
- Issues #22, #97, #99, #100, #101
