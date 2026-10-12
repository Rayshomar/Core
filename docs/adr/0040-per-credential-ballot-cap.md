# ADR-0040: Per-credential ballot cap, newest-first verification and a Stopped deadline

- **Status:** Accepted · Refined by [ADR-0053](0053-deadline-schedule.md) · Amended by [ADR-0049](0049-party-bound-calls-write-once-statuses.md), [ADR-0051](0051-paymaster-checks-bbsc-state.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0024](0024-ballot-rejection-and-invalid-count.md) ("a rejected ballot never costs the vote" becomes "does not cost the vote up to the cap")
- **Refines:** [ADR-0012](0012-configurable-revoting-policy.md)

## Context

Every ballot must have a verification status before the tally, and Stopped had no deadline. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found:

- **[SEC-09](../reviews/2026-10-11-security-ux-review.md#sec-09-one-voter-can-stall-the-move-to-finishing):** a single self-pay voter, or one using another bundler, can submit tens of thousands of cheap ballots. Core's rate limits do not apply to them, and under `ZkComputeLoad::Verify` each needs a heavier verification, so the attempt can sit in Stopped for days.
- **[CONS-03](../reviews/2026-10-11-security-ux-review.md#cons-03-never-costs-the-vote-versus-limits):** "never costs the vote" already conflicted with the PSC's per-credential limit.

Options considered: an on-chain cap on all submissions; a cap on rejected submissions only; off-chain rate limits only.

## Decision

1. **Cap.** The BBSC enforces `max_ballots_per_leaf` on every submission path (aided, self-pay, any bundler). It counts every submission, rejected ones included. **Proposed:** default 10 (value ❓).
2. **Newest first.** Under `last_counts`, Core-API verifies each leaf's ballots from newest to oldest. Once one is verified, the leaf's older ballots are marked superseded without verification. Under `single`, a leaf has at most one non-rejected ballot anyway.
3. **Stopped deadline.** Verification must finish within `verification_window` after the end time (value ❓). **Proposed:** if ballots are still unverified then, `fail()` is allowed with reason `verification_timeout`.
4. The PSC's per-leaf sponsorship limit equals the cap.

## Consequences

- **Positive:** verification work is bounded by *N* × cap, and time in Stopped is bounded.
- **Negative:**
  - A voter whose ballots are rejected as many times as the cap allows cannot vote again; honest clients should never get there.
  - Verifiers still re-verify every ballot that can affect the counted list ([ADR-0033](0033-attestations-re-verify-every-ballot.md)); newest-first ordering limits that work too.

## Related

- [ballot-submission.md §4](../protocols/ballot-submission.md#4-re-voting-and-rejections), [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual), [security model T25](../security-model.md#4-threats-and-mitigations)
