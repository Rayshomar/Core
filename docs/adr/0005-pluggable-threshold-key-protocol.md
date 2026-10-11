# ADR-0005: Pluggable threshold key generation and decryption, protocol TBD

- **Status:** Accepted · Refined by [ADR-0016](0016-develop-on-insecure-dev-backend.md), [ADR-0017](0017-key-holders-run-in-browser.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Rayshomar needs threshold key generation (DKG) and threshold decryption for TFHE. No production-ready, clearly licensed implementation has been chosen yet:

- Zama has published threshold key generation and decryption MPC for TFHE as part of its Threshold KMS. It is open source, but its terms for commercial use must be verified.
- The research literature (e.g. IACR ePrint 2025/699) describes robust threshold protocols for TFHE.
- The legacy `wasm/Design.md` plan (Shamir-splitting a full `ClientKey` and recombining it in JS) is **not** a threshold scheme: one party holds the whole key at generation and again at recovery.

Whatever protocol is chosen must produce the EK, the EvK (needed for [ADR-0004](0004-homomorphic-ballot-sanitization.md)) and the CRS for ZK proofs, and nobody may learn the full DSK or the CRS's secret randomness.

## Decision

We will define a **protocol-agnostic interface** and leave the concrete protocol as an open question (❓):

- **Setup:** parameters (TFHE parameter set, *n*, *t*, party IDs and their SPKs).
- **Key generation:** round-based message exchange, with every message published on the BBSC (or its hash plus DA pointer).
- **Outputs:**
  - public: EK, EvK, CRS and per-party verification data;
  - private: DSKᵢ, one per key holder.
- **Threshold decryption:** `partial_decrypt(DSKᵢ, ct) → (share, proof)`, `verify_partial`, and a public `combine(≥ t shares) → plaintext`.

The interface is specified in [key-generation.md](../protocols/key-generation.md) and [threshold-decryption.md](../protocols/threshold-decryption.md). WASM modules, Core-API and contracts are built against it.

## Consequences

- **Positive:** the rest of the system can be designed and built now; the protocol can be swapped or upgraded later.
- **Negative:**
  - S1 (ballot privacy) and S7 (proofs of correct decryption) cannot be fully claimed until a protocol is chosen.
  - The interface may need revision once a real protocol's round structure is known.
- **Follow-ups:**
  - evaluate Zama's Threshold KMS, including its license;
  - decide whether CRS generation is part of the same ceremony;
  - **Proposed:** an explicitly insecure single-key backend for local development only, which must never be enabled in production builds.

## Related

- [ADR-0006](0006-core-api-holds-one-key-share.md), [security model](../security-model.md)
