# ADR-0003: Core design principles

- **Status:** Accepted · Refined by [ADR-0044](0044-signed-release-manifest.md), [ADR-0055](0055-client-obligations-and-mapping-retention.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Rayshomar-Core is meant to be trustworthy even to people who do not trust its operator. A few properties must hold across every part, and they need to be explicit so later designs can be checked against them.

## Decision

The following are **hard requirements** for all of Rayshomar-Core:

| # | Principle |
|---|---|
| P1 | **No PII in Core.** Core stores only opaque external IDs supplied by the Interface. |
| P2 | **The chain is the source of truth.** The BBSC is authoritative; the Core DB is staging, cache and job state and must be rebuildable from the chain. In no-chain mode the DB board is the bulletin board. |
| P3 | **Core can't decrypt alone.** Core never sees plaintext ballots and holds at most one DSK share; *t ≥ 2*. |
| P4 | **Pinned WASM hashes.** The hashes of the WASM modules approved for an election are recorded on its BBSC. |
| P5 | **The Interface adapts to Core.** Core defines APIs, formats and protocols; clients follow them. |
| P6 | **Independently verifiable.** Every result can be re-verified by a third party from public data with open tools. |

## Consequences

- **Positive:** a clear yardstick for reviews and audits; supports the security properties in [security-model.md](../security-model.md).
- **Negative:**
  - P1 means Core cannot help with identity-related support tasks; the Interface must.
  - P2 requires a chain indexer and idempotent processing.
  - P4 requires a release process that publishes module hashes.
- **Follow-ups:** the DB design must contain no PII columns; the BBSC must store module hashes; Core-API must refuse configurations with *t < 2*.

## Related

- [Overview §10](../overview.md#10-design-principles), [ADR-0006](0006-core-api-holds-one-key-share.md)
