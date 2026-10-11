# ADR-0046: Re-voting resists coercion only weakly; research stronger protection

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0012](0012-configurable-revoting-policy.md) (states the limit of its coercion rationale)

## Context

[ADR-0012](0012-configurable-revoting-policy.md) presents re-voting (`last_counts`) as a way to reduce coercion: a coerced voter can override the coerced ballot later. The [2026-10-11 review, PRIV-01](../reviews/2026-10-11-security-ux-review.md#priv-01-re-voting-is-public-so-it-resists-coercion-only-weakly) found two limits that the docs did not state:

- every ballot is linked to its credential on chain, so a coercer who learns the voter's credential can watch for a later ballot from it. Learning it is easy, for example by having the voter vote on the coercer's phone;
- a coercer who takes the voter's key or passkey can simply vote last, just before the deadline.

Options considered: documenting the limit; documenting it and researching stronger protection; presenting re-voting only as a way to change one's mind.

## Decision

- The documentation states the limit: re-votes are publicly visible per credential, and a coercer holding the key can vote last. Re-voting helps only against a coercer who is present once and neither learns nor keeps the credential.
- The Interface tells voters this in its guidance.
- **Research follow-up (❓):** coercion resistance beyond re-voting, for example JCJ-style fake credentials or anonymous re-voting with nullifiers. A result may later supersede ADR-0012.

## Consequences

- **Positive:** organizers and voters no longer overestimate what re-voting protects against.
- **Negative:** no stronger protection in v1.

## Related

- [security model T10](../security-model.md#4-threats-and-mitigations), [ballot-submission.md §4](../protocols/ballot-submission.md#4-re-voting-and-rejections)
