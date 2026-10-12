# ADR-0041: Registration stays before Starting; clients prompt early

- **Status:** Accepted · Refined by [ADR-0054](0054-readiness-report-and-organizer-guide.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Voters must register a credential in Ready and come back to vote in InProgress. Anyone not registered when Starting begins, or who loses their key afterwards, cannot vote in that attempt ([ADR-0021](0021-credential-lifecycle.md)). The [2026-10-11 review, UX-01](../reviews/2026-10-11-security-ux-review.md#ux-01-voters-must-register-before-voting-starts) rated this a likely cause of large exclusion.

Options considered:
- append-only eligibility batches after unlock, until a registration deadline;
- UX measures in the clients only;
- re-registration after a lost key only.

## Decision

- Eligibility stays fixed at Starting. Append-only batches and re-registration after Starting are **not adopted**.
- Clients, the Interface first, are expected to:
  - register participants at invitation time, so registering is part of accepting the invitation;
  - send reminders before the freeze, and show a countdown to it;
  - show each participant their registration status.
- Core-API exposes per-election registration progress (counts) to the Interface.
- Revisit this decision if turnout data shows large exclusion.

## Consequences

- **Positive:** the BBSC invariants stay as they are, and registration cannot be timed after turnout is visible.
- **Negative:** voters who miss the freeze, or lose their key after it, still cannot vote in that attempt.

## Related

- [ADR-0021](0021-credential-lifecycle.md), [eligibility.md §2](../protocols/eligibility.md#2-registration-state-ready)
