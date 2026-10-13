# ADR-0010: Signature schemes — P-256 first, secp256k1 supported

- **Status:** Accepted · Refined by [ADR-0063](0063-client-portability-and-conformance.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Aided voters authenticate UserOps with an SSK. The Interface wants to manage SSKs with WebAuthn passkeys, which use P-256 (secp256r1). Ethereum's native curve is secp256k1, which `ecrecover` verifies cheaply everywhere. Self-pay voters already have a wallet (EOA).

## Decision

- Three credential kinds exist: **P-256 SPK** (preferred; raw signatures or WebAuthn assertions), **secp256k1 SPK**, and **EOA address** (self-pay; authenticated by `msg.sender`).
- The credential kind is part of the Merkle leaf ([eligibility.md](../protocols/eligibility.md)).
- The SAC verifies P-256 through the precompile where available (RIP-7212 on many L2s, EIP-7951 on Ethereum L1) and a Solidity verifier otherwise.

## Consequences

- **Positive:** passkey-friendly UX; classic keys and wallets still work.
- **Negative:**
  - Parsing WebAuthn assertions (authenticator data, client data JSON) adds gas and code.
  - The fallback verifier is expensive on chains without a precompile.
- **Follow-ups:** the signing module must support both curves and the WebAuthn encoding.

## Related

- [wasm/Design.md](../../wasm/Design.md), [contracts/Design.md](../../contracts/Design.md)
