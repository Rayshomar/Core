# ADR-0017: Key holders run DKG and decryption in the browser

- **Status:** Superseded by [ADR-0032](0032-native-key-holder-agent.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0005](0005-pluggable-threshold-key-protocol.md)

## Context

Authorities could run DKG and partial decryption in a browser (WASM), in a native CLI or daemon, or on hosted nodes. The browser gives the best experience, but threshold generation of the large EvK may be too heavy for a browser tab, and the browser cannot do FHE computation (needed to verify a tally).

## Decision

- Authorities run **both DKG and partial decryption in the browser** through the `dkg` and `decryption` WASM modules, as designed in [wasm/Design.md](../../wasm/Design.md).
- Tally verification, which cannot run in the browser, is delegated to verifier attestations ([ADR-0018](0018-tally-attestations-before-decryption.md)).
- Feasibility MUST be benchmarked as soon as a production backend candidate exists ([ADR-0016](0016-develop-on-insecure-dev-backend.md)). If browser key generation is infeasible, `rayshomar-cli` ([ADR-0015](0015-native-cli-for-direct-participation.md)) is the fallback runtime, recorded in a new ADR.

## Consequences

- **Positive:** authorities need nothing but a browser; the same modules serve the web apps and the CLI.
- **Negative:**
  - Real risk that browser memory or time limits are exceeded for EvK generation with production parameters.
  - Long-running rounds need resumable state (the module's `state` is serializable).
- **Follow-ups:** benchmark the candidate backend in browsers (memory, time, multi-threading modes).

## Related

- [ADR-0018](0018-tally-attestations-before-decryption.md), [ADR-0019](0019-passphrase-encrypted-share-backups.md)
