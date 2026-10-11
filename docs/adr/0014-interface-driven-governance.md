# ADR-0014: Interface-driven governance of transitions

- **Status:** Accepted · Amended by [ADR-0018](0018-tally-attestations-before-decryption.md), [ADR-0037](0037-core-partial-first-attested-results.md) · Refined by [ADR-0022](0022-transition-permissions.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Someone must trigger manual transitions: start, early stop, cancel, and advancing after failures. The options were: the Interface through Core-API; the Interface plus an on-chain authority quorum; or authorities only.

## Decision

- **The Interface requests every transition through Core-API**, authenticated with its Bearer token.
- Core-API carries out the transition on chain with its **operator role**, or the transition happens automatically on a deadline Core tracks.
- Independently, the BBSC enforces the voting window and the legal phase order.
- Every transition is emitted as an on-chain event and recorded in the Core DB audit trail.

## Consequences

- **Positive:** simple UX and operations.
- **Negative:** authorities and voters must trust the Interface and the Core operator for **liveness and timing**. This is recorded in the [security model](../security-model.md#2-actors-and-trust). It does not affect privacy or tally correctness.
- **Follow-ups:**
  - a future ADR may require on-chain authority approval for sensitive transitions (cancel, early stop);
  - define Core's exact operator permissions on the DSC and BBSC.

## Related

- [ADR-0011](0011-configurable-deployer-scope.md), [ADR-0013](0013-election-attempts-and-terminal-states.md)
