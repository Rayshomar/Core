# ADR-0016: Develop on the insecure-dev key backend; choose the production backend later

- **Status:** Accepted · Refined by [ADR-0044](0044-signed-release-manifest.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0005](0005-pluggable-threshold-key-protocol.md)

## Context

[ADR-0005](0005-pluggable-threshold-key-protocol.md) defined a pluggable interface for threshold key generation and decryption but left the protocol open. The candidates (Zama's Threshold KMS, an own implementation, a mix of both) each need weeks of evaluation, a license check or cryptographic engineering. Meanwhile the contracts, Core-API, WASM modules and CLI must be built and tested end to end.

## Decision

- All parts are built and tested against the interface using the **`insecure-dev` backend**: one party generates an ordinary key and simulates shares.
- The production backend is chosen **before the first production election** and recorded in its own ADR.
- `insecure-dev` MUST be behind a non-default build feature and MUST NOT be present in released artifacts.
- The BBSC records `backend_id`, so an election run with it is publicly identifiable, and `rayshomar-cli verify` flags it.

## Consequences

- **Positive:** development is unblocked; the interface gets exercised early, which shows whether it fits real protocols.
- **Negative:**
  - Security properties S1 and S7 cannot be claimed until the production backend lands.
  - The interface may need changes once a real round structure is known.
- **Follow-ups:**
  - production backend selection (license check of Zama's KMS included);
  - CRS ceremony scope;
  - robustness, blame handling and proof format for partials;
  - key resharing.

## Related

- [key-generation.md §7](../protocols/key-generation.md#7-backends), [ADR-0017](0017-key-holders-run-in-browser.md)
