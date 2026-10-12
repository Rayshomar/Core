# ADR-0037: Core posts its partial first; results are posted with verifier attestations

- **Status:** Accepted · Refined by [ADR-0049](0049-party-bound-calls-write-once-statuses.md), [ADR-0052](0052-chain-operators-and-sequencers.md), [ADR-0053](0053-deadline-schedule.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0022](0022-transition-permissions.md) (when `fail()` is allowed)
- **Amends:** [ADR-0014](0014-interface-driven-governance.md) (posting the result is no longer an operator-only transition)

## Context

The [2026-10-11 review, SEC-06](../reviews/2026-10-11-security-ux-review.md#sec-06-core-can-see-the-result-first-and-force-a-re-run) found that Core can learn the result first and then turn the attempt into a failure, forcing a re-run. That defeats the "no cancel after peeking" aim of [ADR-0022](0022-transition-permissions.md). There are two ways:

- **Last mover.** Once *t* − 1 valid authority partials are public, Core combines them privately with its own share, sees the result, and withholds its partial until the deadline passes.
- **Invalid marking.** Partial verification and `fail()` are operator-only and unchecked on chain, so Core can mark valid partials invalid and call `fail()`.

Options considered: Core posts first, with open, attested result posting; Core posts first with a strict `fail()` but operator-only results; requiring that authorities alone can reach *t*.

## Decision

1. **Core commits first.** When the decryption window opens, Core-API posts its own partial decryption. The BBSC accepts authority partials only after the operator's partial is recorded.
2. **Results are attested.** Verifiers check the proof of every posted partial, combine *t* valid ones, decode the result and post `attestResult(result_hash)`. Once *k* distinct verifiers ([ADR-0034](0034-authorities-approve-verifiers.md)) have attested the same result, **anyone** may call `postResult(result)`. The BBSC checks the hash and moves to Finished. Core-API normally does this. Its `postPartialVerification` remains informational and no longer decides the outcome.
3. **`fail()` only for missing partials.** After the decryption deadline, `fail()` is allowed only if fewer than *t* partials were posted. **Proposed:** if *t* or more were posted but verifiers cannot attest a result because too many partials are invalid, `fail()` becomes allowed after a further result deadline, with reason `invalid_partials`.

## Consequences

- **Positive:**
  - Core cannot learn the result before committing its share, and cannot turn a valid result into a failure.
  - The result is attested before the attempt is Finished, not only checkable afterwards.
- **Negative:**
  - Verifiers are needed in a second step (small compute, but another liveness dependency).
  - Core can still block the decryption by never posting its partial, but only before it has seen anything. Core is already trusted for liveness.
- **Follow-ups:** the length of the result deadline (review UX-09).

## Related

- [threshold-decryption.md](../protocols/threshold-decryption.md), [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual), [security model T24](../security-model.md#4-threats-and-mitigations)
