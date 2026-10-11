# ADR-0038: A DKG abort ends the attempt

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0013](0013-election-attempts-and-terminal-states.md) (an aborted DKG no longer returns the same attempt to Ready)
- **Refines:** [ADR-0022](0022-transition-permissions.md) (the operator may also fail an attempt from `Locked`)

## Context

[ADR-0013](0013-election-attempts-and-terminal-states.md) returned the attempt from Starting to Ready after an aborted DKG. The [2026-10-11 review, CONS-01](../reviews/2026-10-11-security-ux-review.md#cons-01-the-starting-to-ready-retry-after-deployment) found that this contradicts the rest of the design:

- the DKG runs after the BBSC is deployed with the frozen eligibility root and configuration, yet Ready lets both be edited, so a retry needs a second BBSC, against "one BBSC per attempt";
- a retry on the same BBSC reuses the DKG `session_id`, and the BBSC's DKG messages carry no session;
- the abandoned BBSC would stay `Locked` forever with no on-chain record of the abort.

Options considered: the abort ends the attempt; retrying the DKG in place; allowing several BBSCs per attempt.

## Decision

- If the DKG cannot complete, Core-API calls a new BBSC function **`abort(reason)`**, which moves the BBSC from `Locked` to `Failed`. The attempt becomes `Failed`, with the blame output recorded.
- The election may then open a new attempt with a fresh BBSC; registrations carry over or are reset per [ADR-0021](0021-credential-lifecycle.md).
- A fee-check failure, which happens before deployment, still returns the attempt from Starting to Ready, because no BBSC exists yet.
- Each attempt has exactly one DKG session; `session_id` stays `keccak256("rayshomar/dkg/v1" ‖ chain_id ‖ bbsc_address)`.

## Consequences

- **Positive:** one BBSC per attempt holds; every abort is on chain; no DKG session is reused.
- **Negative:** a DKG failure costs a new deployment and a new attempt, and participants must check whether their registration carried over.

## Related

- [overview §8](../overview.md#8-election-life-cycle), [key-generation.md §5](../protocols/key-generation.md#5-coordination-and-failure), [contracts/Design.md §2.2](../../contracts/Design.md#22-phases)
