# ADR-0015: Native CLI for direct participation and verification

- **Status:** Accepted · Refined by [ADR-0029](0029-repository-layout.md), [ADR-0030](0030-cli-registration-tokens.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Participants and auditors must be able to take part in, or verify, an election without the proprietary Interface ([P5, P6](0003-core-design-principles.md)), and developers need an easy test harness. The options were a native CLI, Node.js scripts over the WASM build, and a browser test page.

## Decision

We will provide **`rayshomar-cli`**, a native Rust binary built from the **same crates** as the WASM modules. Each module crate is both an `rlib` and a `cdylib`. Commands cover:

- key generation and registration;
- self-pay voting;
- taking part in DKG and decryption;
- **verifying an election end to end**.

Full verification (recomputing the sanitized tally) is native-only, because TFHE-rs's JS/WASM API does not support FHE computation.

## Consequences

- **Positive:** an open path to participate and audit; a primary integration-test harness; identical crypto code in browser and CLI.
- **Negative:**
  - The CLI needs its own chain/RPC client.
  - The crate layout must separate pure logic from wasm-bindgen glue.
- **Follow-ups:** the CLI's location in the repo is ❓ (e.g. `cli/`).

## Related

- [wasm/Design.md](../../wasm/Design.md)
