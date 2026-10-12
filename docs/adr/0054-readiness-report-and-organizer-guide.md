# ADR-0054: Core-API reports election readiness; organizers get a pre-flight guide

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0041](0041-registration-stays-before-starting.md) (registration progress becomes part of a readiness report), [ADR-0023](0023-dsc-safe-module-budgeted-operator.md) (the fee estimate is available throughout Ready)

## Context

The [2026-10-11 review, UX-08](../reviews/2026-10-11-security-ux-review.md#ux-08-organizer-friction) found that organizers face many steps without guidance. The decisions taken since added more:

- recruiting at least two independent verifiers with native hardware ([ADR-0034](0034-authorities-approve-verifiers.md), [ADR-0048](0048-performance-targets-before-v1.md));
- choosing `min_counted` ([ADR-0033](0033-attestations-re-verify-every-ballot.md));
- confirming excluded authorities ([ADR-0039](0039-authority-exclusion-needs-confirmation.md));
- distributing tokens in `token_only` elections ([ADR-0036](0036-registration-integrity.md));
- getting authorities to install the key-holder agent and compare fingerprints ([ADR-0032](0032-native-key-holder-agent.md));
- scheduling a DKG with every authority present ([ADR-0047](0047-accepted-v1-limitations.md));
- a Safe budget approval against a fee estimate that was computed only at Starting ([ADR-0023](0023-dsc-safe-module-budgeted-operator.md)).

Organizers learned about a missing piece only when a start was refused or the DKG failed.

Options considered: a readiness report plus an organizer guide; a guide and an early fee estimate only; additionally, budget approvals per period instead of per election.

## Decision

- Core-API offers a **readiness report** for each attempt in Ready, recomputed on request. Each check is marked *blocking* (a start request would be refused) or *warning*.
  - **Blocking:**
    - every authority has registered, or its exclusion was confirmed ([ADR-0039](0039-authority-exclusion-needs-confirmation.md)), and *t* ≤ *n*;
    - the verifier set has at least *k* addresses, *k* ≥ 2, and does not include Core's operator ([ADR-0034](0034-authorities-approve-verifiers.md));
    - an approved budget covers the fee estimate ([ADR-0023](0023-dsc-safe-module-budgeted-operator.md));
    - every deadline is at least the chain's lower bound ([ADR-0052](0052-chain-operators-and-sequencers.md), [ADR-0053](0053-deadline-schedule.md));
    - the WASM digests and the DKG backend are in a signed release manifest ([ADR-0044](0044-signed-release-manifest.md)).
  - **Warning:**
    - fewer registered voters than `min_counted`, in which case the result could never be decrypted ([ADR-0033](0033-attestations-re-verify-every-ballot.md));
    - registration progress ([ADR-0041](0041-registration-stays-before-starting.md));
    - registration tokens issued but not used;
    - the permissioned-chain label ([ADR-0052](0052-chain-operators-and-sequencers.md)).
- The **fee estimate** is available throughout Ready, not only at Starting, so owners can approve the budget early. The formula stays ❓.
- An **organizer guide** with a pre-flight checklist, based on the same checks, is written together with the Interface team once the open values (fees, deadlines, verifier hardware) are known. It covers:
  - recruiting authorities and independent verifiers;
  - installing the agent and comparing fingerprints;
  - scheduling the DKG with every authority present;
  - approving the budget;
  - deciding on carry-over for a new attempt.
- Budget approvals per period are not adopted. The per-election approval stays ([ADR-0023](0023-dsc-safe-module-budgeted-operator.md)).

## Consequences

- **Positive:**
  - Problems surface in Ready instead of at the start or during the DKG.
  - One set of checks feeds the Interface's UI and the guide.
  - Exclusions are less likely to be confirmed carelessly (security model T27).
- **Negative:**
  - One more API to maintain.
  - The guide waits for values that are still open.
- **Follow-ups:** the report's schema (Swagger); the guide.

## Related

- [overview §8.2](../overview.md#82-ready), [src/Design.md §4](../../src/Design.md#4-api-surface-groups-only)
