# ADR-0012: Configurable re-voting policy

- **Status:** Accepted · Refined by [ADR-0024](0024-ballot-rejection-and-invalid-count.md), [ADR-0040](0040-per-credential-ballot-cap.md), [ADR-0046](0046-revoting-coercion-limits.md), [ADR-0049](0049-party-bound-calls-write-once-statuses.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Allowing voters to re-vote, with the last ballot counting, is a common way to reduce coercion. Some elections, however, require that a cast ballot be final.

## Decision

Each election sets `revote_policy`, recorded in the BBSC configuration:

- `single`: the BBSC accepts one ballot per credential;
- `last_counts`: each new ballot supersedes the previous one, and the tally uses each credential's **latest verified** ballot.

Ballots are linked to credentials on chain, so selecting which ballot counts is public bookkeeping and needs no homomorphic selection.

## Consequences

- **Positive:** coercion mitigation where wanted; finality where required.
- **Negative:** how many times each credential re-voted is public.
- **Follow-ups (❓):**
  - Under `single`, may a voter resubmit after their ballot is *rejected*?
  - Under `last_counts`, does a rejected latest ballot fall back to the previous verified one? (Proposed: yes.)

## Related

- [ballot-submission.md](../protocols/ballot-submission.md), [security model T10](../security-model.md#4-threats-and-mitigations)
