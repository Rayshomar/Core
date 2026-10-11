# ADR-0022: Who may close, fail and cancel

- **Status:** Accepted · Refined by [ADR-0037](0037-core-partial-first-attested-results.md), [ADR-0038](0038-dkg-abort-ends-attempt.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0013](0013-election-attempts-and-terminal-states.md) (cancel allowed in Starting too; never after voting ends)
- **Refines:** [ADR-0014](0014-interface-driven-governance.md)

## Context

Open points:
- whether anyone may trigger the purely time-based transitions (`close()` after the end time, `fail()` after the decryption deadline);
- in which states an attempt may be cancelled. Cancelling during Finishing could not hide a result (anyone can combine *t* public partials), and it would allow "cancel after peeking".

## Decision

- **`close()` and `fail()` are operator-only (Core-API)**, consistent with [ADR-0014](0014-interface-driven-governance.md). The BBSC still rejects ballots after the end time even if `close()` has not been called.
- **Cancellation is allowed only before voting ends:** in Ready, Starting and InProgress. From Stopped on, the only exits are Finished and Failed.

## Consequences

- **Positive:** a single, simple governance model; no cancel-after-peeking.
- **Negative:** if Core is unavailable, a closed-but-not-marked attempt or a stuck Finishing waits for Core; ballot safety is unaffected.

## Related

- [overview §8](../overview.md#8-election-life-cycle), [contracts/Design.md §2.2](../../contracts/Design.md#22-phases)
