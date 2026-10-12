# ADR-0045: Core's key share is excluded from backups; no everlasting privacy

- **Status:** Accepted · Refined by [ADR-0055](0055-client-obligations-and-mapping-retention.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0028](0028-pluggable-secret-backends.md)

## Context

Core-API destroys its envelope-encrypted DSK share when an attempt ends, by setting the database row to NULL ([ADR-0006](0006-core-api-holds-one-key-share.md)). The [2026-10-11 review, SEC-13](../reviews/2026-10-11-security-ux-review.md#sec-13-crypto-shredding-is-defeated-by-backups) found that this does not destroy it:

- earlier DB backups still hold the wrapped share;
- if the key-encryption key is long-lived, a backup plus that key recovers the share years later;
- the ballots stay public forever, so a later leak of *t* shares decrypts every ballot of that election. The documents never said that there is no *everlasting privacy*, meaning privacy that survives a later key compromise.

Options considered: a per-attempt key in the secret backend that is deleted at the end; excluding key material from backups; documentation only.

## Decision

- Core's DSK share is **never included in DB backups**. **Proposed:** `key_material` rows of kind `core_dsk_share` live in a separate schema that backup jobs skip.
- Destroying the share at the attempt's terminal state therefore removes its only copy outside the secret backend's key-encryption key.
- The security model states that Rayshomar provides **no everlasting privacy**: anyone who later obtains *t* shares, for example from retained authority backups, can decrypt the ballots of that attempt.

## Consequences

- **Positive:** routine backups no longer undo the destruction of Core's share; the limit is stated honestly.
- **Negative:**
  - If the database is lost during an attempt, Core's share is lost with it. Core counts as one key holder, so this is a liveness risk (T8) and not a privacy one; choose *n* with a margin.
  - The rule is operational and must be enforced in every deployment's backup configuration.

## Related

- [db/Design.md §4](../../db/Design.md#4-tables), [src/Design.md §8](../../src/Design.md#8-keys-and-secrets), [security model T31](../security-model.md#4-threats-and-mitigations)
