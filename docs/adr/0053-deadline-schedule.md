# ADR-0053: Deadlines form one schedule; their values are set by benchmarks

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0018](0018-tally-attestations-before-decryption.md) (the attestation deadline), [ADR-0037](0037-core-partial-first-attested-results.md) (the decryption and result deadlines), [ADR-0040](0040-per-credential-ballot-cap.md) (the verification window), [ADR-0048](0048-performance-targets-before-v1.md) (benchmarks also set the deadline defaults)

## Context

The [2026-10-11 review, UX-09](../reviews/2026-10-11-security-ux-review.md#ux-09-missing-deadlines) found that the deadlines after voting were incomplete:

- the attestation deadline was ❓ ([ADR-0018](0018-tally-attestations-before-decryption.md));
- the decryption deadline, and the result deadline that [ADR-0037](0037-core-partial-first-attested-results.md) proposed, had no length;
- the verification window ([ADR-0040](0040-per-credential-ballot-cap.md)) had no value;
- none of them had a default, so the time from the end of voting to the result was unbounded.

[ADR-0052](0052-chain-operators-and-sequencers.md) adds a lower bound: every deadline must exceed the target chain's forced-inclusion delay.

Options considered: one schedule now, with values set by benchmarks; fixed default values now; per-election values with no defaults.

## Decision

1. **One schedule.** Every election has the following durations. They are recorded in the BBSC configuration, frozen at unlock and enforced on chain with `block.timestamp`.

   | Duration | Starts | Must be done | If missed |
   |---|---|---|---|
   | `dkg_round_secs` | Each DKG round opens | Every expected message of the round is posted | The DKG aborts and the attempt fails ([ADR-0038](0038-dkg-abort-ends-attempt.md)) |
   | `verification_window_secs` | End time | Every ballot has a final status ([ADR-0049](0049-party-bound-calls-write-once-statuses.md)) | **Proposed:** `fail()` with reason `verification_timeout` ([ADR-0040](0040-per-credential-ballot-cap.md)) |
   | `attestation_window_secs` | `postTally` | *k* tally attestations | `fail()` with reason `attestation_timeout` ([ADR-0022](0022-transition-permissions.md)) |
   | `decryption_window_secs` | The decryption window opens | *t* partials posted | `fail()` only if fewer than *t* partials were posted ([ADR-0037](0037-core-partial-first-attested-results.md)) |
   | `result_window_secs` | The decryption window ends | *k* result attestations | **Proposed:** `fail()` with reason `invalid_partials` ([ADR-0037](0037-core-partial-first-attested-results.md)) |

2. **Lower bound.** Each duration must exceed the target chain's forced-inclusion delay plus a margin ([ADR-0052](0052-chain-operators-and-sequencers.md)). Core-API refuses shorter values.
3. **Defaults.** Core-API applies a default when the Interface sets no value. The defaults are set by the [ADR-0048](0048-performance-targets-before-v1.md) benchmarks, because verification and attestation time depend on verification throughput. **Proposed method:** the benchmarked time for the reference election on reference hardware, multiplied by a safety factor, and never below the lower bound. Values ❓.
4. An election may lengthen any duration.

## Consequences

- **Positive:**
  - The time from the end of voting to the result is bounded by the sum of the durations.
  - Every missed deadline has a defined outcome.
  - The BBSC, Core-API and the DB share one list of deadlines.
- **Negative:**
  - No numbers until the benchmarks exist.
  - A long forced-inclusion delay lengthens every step.
- **Follow-ups:** the default values; whether the **Proposed** failure reasons `verification_timeout` and `invalid_partials` are adopted.

## Related

- [overview §8](../overview.md#8-election-life-cycle), [threshold-decryption.md](../protocols/threshold-decryption.md), [db/Design.md §4.3](../../db/Design.md#43-election-core-owned), [security model §5](../security-model.md#5-limitations-and-non-goals)
