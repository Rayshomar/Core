# ADR-0044: A signed release manifest anchors official code

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0016](0016-develop-on-insecure-dev-backend.md), [ADR-0003](0003-core-design-principles.md) (P4 needs a release process that publishes module hashes)

## Context

Core-API writes the WASM digests and the DKG `backend_id` to the BBSC itself. The [2026-10-11 review, SEC-12](../reviews/2026-10-11-security-ux-review.md#sec-12-backend-id-and-wasm-digests-are-self-declared) found that nothing independent checks them:

- a self-hosting operator can build Core with `insecure-dev`, serve development modules, pin their digests and record a production `backend_id`;
- `rayshomar-cli verify` was to flag "unknown" digests, but no list of known digests existed;
- `verify` did not re-check the DKG transcript.

Options considered: a signed release manifest; an on-chain release registry; documentation only.

## Decision

- Every Rayshomar-Core release is built **reproducibly** in a pinned toolchain image, so anyone can rebuild it and compare digests.
- The maintainers publish a **signed release manifest** per release, listing:
  - the SHA-256 digest of every WASM artifact and JS glue file;
  - the digests of the `rayshomar-cli` / key-holder agent binaries;
  - the DKG backend IDs approved for production. `insecure-dev` is never among them.

  **Proposed:** the manifest is JSON, signed by a threshold of maintainer keys; format and key management ❓.
- Core-API pins on a BBSC only digests from a signed manifest.
- The key-holder agent ([ADR-0032](0032-native-key-holder-agent.md)) and the CLI refuse an election whose pinned digests or `backend_id` are not in a manifest they trust. Voter clients are expected to do the same where they can.
- `rayshomar-cli verify` checks the digests and `backend_id` against the manifest, and re-verifies the DKG transcript with the declared backend.

## Consequences

- **Positive:**
  - Pinned hashes (P4) now mean "the code the maintainers released", not "the code Core chose".
  - A development backend can no longer pass as production unnoticed.
- **Negative:**
  - A release process with reproducible builds and key management for the signers.
  - Clients must ship with, or fetch, the maintainers' public keys.
  - A browser still cannot show voters which code ran (T21).

## Related

- [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving), [key-generation.md §7](../protocols/key-generation.md#7-backends), [security model T1, T30](../security-model.md#4-threats-and-mitigations)
