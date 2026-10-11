# ADR-0006: Core-API holds one key share

- **Status:** Accepted · Refined by [ADR-0028](0028-pluggable-secret-backends.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Core-API coordinates the DKG. It could act only as a coordinator, hold one share like an authority, or do either depending on configuration.

## Decision

Core-API is **one of the *n* key holders** and holds **exactly one** DSK share in every election. It also coordinates the rounds. Core-API refuses any election configuration with *t < 2*.

## Consequences

- **Positive:** Core is always online, so only *t − 1* authorities need to show up for decryption, which helps liveness in small elections.
- **Negative:**
  - **Core plus *t − 1* authorities can decrypt anything**, individual ballots included. Organizers must understand that Core counts as a key holder; for high-stakes elections, documentation SHOULD recommend *t ≥ 3*.
  - Core becomes a target, so its share MUST be envelope-encrypted at rest with a key kept outside the DB, and destroyed when the attempt ends.
- **Follow-ups:** decide where the key-encryption key lives (environment, KMS or HSM).

## Related

- [ADR-0003 P3](0003-core-design-principles.md), [ADR-0005](0005-pluggable-threshold-key-protocol.md), [security model §2](../security-model.md#2-actors-and-trust)
