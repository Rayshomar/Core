# ADR-NNNN: <Short title in imperative form>

- **Status:** Proposed | Accepted | Deprecated | Superseded by [ADR-XXXX](XXXX-title.md)
- **Date:** YYYY-MM-DD
- **Deciders:** <names or "Rayshomar-Core maintainers">
- **Amends / Refines / Supersedes:** <optional: [BA-nn](Base_Architecture.md#ba-nn-title) or [ADR-XXXX](XXXX-title.md), and what changes>

## Context

What problem are we solving? Which forces, constraints and facts matter? Which options were considered?

## Decision

What we decided, in active voice: "We will …".

## Consequences

- **Positive:** what gets easier or safer.
- **Negative:** costs, risks, things that get harder.
- **Follow-ups:** work or open questions this decision creates.

## Implementation impact

Written by the decider, who knows best what changes. The planner turns this section into issues ([BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

- **Docs and requirements:** the doc sections this ADR changes, and the requirement IDs it adds, changes or retires (for example `[BS-07]`).
- **Built code affected:** code that is already ✅ or 🚧 and no longer matches. This ADR's merge request sets those markers to `📐 since ADR-NNNN`. Write "none" while nothing affected is built.
- **Migration:** what happens to existing state: deployed BBSCs (immutable, so usually "from the next attempt"), DB migrations, data-format versions, pinned WASM hashes (P4).
- **Criticality:** whether the work is security-critical (conformance tests first) or low-risk.
- **Order:** what must land first, and which milestone needs it.

## Related

Links to BA sections, other ADRs, docs and issues.
