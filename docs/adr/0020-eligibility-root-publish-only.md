# ADR-0020: Eligibility root is verified by publication only

- **Status:** Accepted · Refined by [ADR-0036](0036-registration-integrity.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Core-API and the Interface together control the eligibility list, so they could inject fake credentials (ballot stuffing, T6). Stronger options considered:
- an authority quorum signing the root (amends ADR-0014);
- an authority objection window;
- an Interface signature on the root.

## Decision

The eligibility root is guarded by **publication only**:
- the full leaf list and the voter and authority counts are published and referenced from the BBSC;
- participants check their own inclusion;
- anyone can recompute the root and compare the counts with official numbers.

Nothing gates Starting. [ADR-0014](0014-interface-driven-governance.md) stays unchanged.

## Consequences

- **Positive:** no extra step or party in Starting; simple.
- **Negative:** ballot stuffing by Core plus the Interface is detectable only after the fact, and only if someone compares counts. T6 keeps this residual risk.
- **Follow-ups:** revisit if customers need preventive control. Authority sign-off during DKG round 0 remains the natural extension.

## Related

- [eligibility.md §3](../protocols/eligibility.md#3-the-eligibility-tree-state-starting), [security model T6](../security-model.md#4-threats-and-mitigations)
