# ADR-0024: Rejected ballots never cost the vote; invalid count is configurable

- **Status:** Accepted · Amended by [ADR-0040](0040-per-credential-ballot-cap.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0012](0012-configurable-revoting-policy.md), [ADR-0004](0004-homomorphic-ballot-sanitization.md)

## Context

[ADR-0012](0012-configurable-revoting-policy.md) left open what a *rejected* ballot (failed ZK proof) means for each re-voting policy. [ADR-0004](0004-homomorphic-ballot-sanitization.md) left open whether results report how many ballots were zeroed by sanitization.

## Decision

- **A rejected ballot never consumes the voter's right to vote:**
  - `single`: once a rejection is posted, the BBSC accepts a new ballot from the same leaf;
  - `last_counts`: the latest **verified** ballot counts, falling back to an earlier verified one.
- **Invalid-ballot count is configurable per election** (`report_invalid`). When enabled, the tally gets an extra entry `Σ(1 − v)`, an aggregate only.

## Consequences

- **Positive:** honest client bugs don't disenfranchise voters; transparency about invalid ballots where wanted.
- **Negative:**
  - Under `single`, a voter whose ballot is pending verification must wait for the result before retrying.
  - Repeated rejections are bounded only by rate limits.

## Related

- [ballot-submission.md §4](../protocols/ballot-submission.md#4-re-voting-and-rejections), [ballot-types.md](../protocols/ballot-types.md)
