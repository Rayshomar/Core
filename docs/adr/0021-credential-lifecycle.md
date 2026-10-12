# ADR-0021: Credential life cycle — carry-over, loss and retention

- **Status:** Accepted · Refined by [ADR-0039](0039-authority-exclusion-needs-confirmation.md), [ADR-0050](0050-registration-bound-to-attempt.md), [ADR-0055](0055-client-obligations-and-mapping-retention.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0013](0013-election-attempts-and-terminal-states.md)

## Context

Three open questions concerned registered credentials:
1. whether they carry over to a new attempt after Cancelled or Failed;
2. what happens when a voter loses their SSK after Starting;
3. how long Core keeps the `external_id ↔ credential` mapping (T13).

## Decision

1. **Carry-over is decided by the Interface per new attempt.** The "new attempt" request carries a flag: keep registrations (participants may still replace them in Ready) or reset them.
2. **No SSK recovery after Starting.** Eligibility stays immutable after unlock. Loss is prevented by preferring synced WebAuthn passkeys; a voter who loses their key cannot vote with the aided path in that attempt.
3. **Mapping retention is configurable per election:** a retention period after Finished, where 0 means erase at Finished. After it expires, Core erases `credential`, `pop` and the link to `external_id`.

## Consequences

- **Positive:** flexible for different customers; the BBSC invariants stay intact; linkability can be minimized where required.
- **Negative:**
  - Lost SSKs disenfranchise voters for that attempt.
  - Short retention periods limit Core's ability to help in disputes.

## Related

- [eligibility.md](../protocols/eligibility.md), [db/Design.md §4.5](../../db/Design.md#45-participant-core-owned)
