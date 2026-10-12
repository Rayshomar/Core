# ADR-0052: Chain operators and sequencers — permissioned chains are labelled, key holders submit independently, deadlines exceed the forced-inclusion delay

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0008](0008-multi-target-bulletin-board.md) (elections on permissioned EVM chains no longer carry the full privacy and integrity claims)
- **Refines:** [ADR-0035](0035-no-chain-mode-for-tests-only.md) (key holders and verifiers also choose how they submit), [ADR-0037](0037-core-partial-first-attested-results.md) (closes a remaining way to veto a result)

## Context

The [2026-10-11 review, SEC-17](../reviews/2026-10-11-security-ux-review.md#sec-17-sequencers-and-validators-control-time-and-inclusion) found that the chain is trusted for more than the security model said:

- On an L2, the sequencer decides which transactions get in and sets `block.timestamp` within the protocol's bounds. Forced inclusion through L1 typically takes hours.
- On a permissioned chain, the validators may be the organizer or the Core operator.

The decisions of 2026-10-11 added several deadlines, all measured with `block.timestamp` and all depending on inclusion: DKG rounds, the verification window ([ADR-0040](0040-per-credential-ballot-cap.md)), and the attestation, decryption and result deadlines ([ADR-0037](0037-core-partial-first-attested-results.md)). Whoever controls the inclusion of authority partials can therefore:

1. see the partials before they are on chain;
2. combine them with Core's partial, which is posted first, and learn the result;
3. keep them out until the decryption deadline, so `fail()` becomes allowed and the election is re-run.

That reopens the result veto (security model T24). Two parties can be in this position: the operator of a permissioned chain, and Core-API itself when authority UserOps go only through its bundler endpoint.

Options considered: rules plus a new threat entry; excluding permissioned chains from the privacy and integrity claims; documentation only. The maintainers combined the second option for permissioned chains with the rules of the first for public chains.

## Decision

1. **Elections on permissioned chains are labelled.** Permissioned EVM chains remain a deployment target. An election on one is labelled as giving **no privacy or integrity guarantee against the chain operator**, who can censor, reorder and skew time. Core-API's chain configuration declares each chain as public or permissioned. Core-API records the label in the BBSC configuration and reports it in its API and in the readiness report ([ADR-0054](0054-readiness-report-and-organizer-guide.md)).
2. **Key holders and verifiers submit independently.**
   - Key-holder agents send their UserOps through a bundler their operator chooses, with fallbacks, and never only through Core-API's bundler endpoint. If a message or partial is not included in time, the agent resubmits through another route.
   - Verifiers send their attestations through an RPC endpoint they choose, as they already read through one ([ADR-0035](0035-no-chain-mode-for-tests-only.md)).
3. **Deadlines exceed the forced-inclusion delay.**
   - For each supported public chain, the maintainers measure and publish its forced-inclusion delay and timestamp drift.
   - Every on-chain deadline ([ADR-0053](0053-deadline-schedule.md)) must be longer than that delay plus a margin, so an authority can force its transaction in through L1 before the deadline.
   - Core-API refuses a configuration that violates this.

## Consequences

- **Positive:**
  - On public chains, neither Core-API nor a sequencer can turn a valid result into a failure by holding back partials.
  - Organizers and auditors can see when an election relies on a chain operator.
- **Negative:**
  - Elections on permissioned chains lose their full guarantees.
  - On some L2s the deadlines become hours long, which delays results.
  - Key-holder agents need bundler configuration.
- **Residual risks** (security model T32):
  - a sequencer can still delay transactions up to the forced-inclusion delay, including ballots near the end of the voting window (T9);
  - an L2 whose forced-inclusion path is unavailable gives no protection.
- **Follow-ups:** the measured values per supported chain; the label's format in the BBSC configuration.

## Related

- [overview §7.1](../overview.md#71-deployment-targets-adr-0008), [contracts/Design.md §7](../../contracts/Design.md#7-deployment-targets), [threshold-decryption.md §4](../protocols/threshold-decryption.md#4-result-attestation-and-failure), [security model §2, T24, T32](../security-model.md#4-threats-and-mitigations)
