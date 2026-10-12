# ADR-0048: Performance targets for voter devices and verifiers, set by benchmarks before v1

- **Status:** Accepted · Refined by [ADR-0053](0053-deadline-schedule.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0031](0031-zk-compute-load-verify.md) (its "benchmark both settings" follow-up)

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found two unbounded costs:

- **[UX-04](../reviews/2026-10-11-security-ux-review.md#ux-04-proving-on-low-end-phones):** a voter on a low-end phone downloads the TFHE WASM, the EK and the CRS and builds the ZK proof, possibly single-threaded. There is no target time and no ballot-size limit to match it. The browser thread pool needs COOP/COEP headers or a `coordinator.js` at the web root.
- **[FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-04-verification-cost-is-multiplied-across-parties):** with [ADR-0033](0033-attestations-re-verify-every-ballot.md), every verifier re-verifies every relevant proof and repeats the sanitization. [ADR-0031](0031-zk-compute-load-verify.md) made each verification heavier, so small independent verifiers may need server-class hardware.

## Decision

Before v1, the following are defined and checked by benchmarks:

1. **Voter-device target.** Proof generation, including downloads, completes within *N* seconds on device class *D* (values ❓).
2. **Ballot-size limits.** The maximum candidates and ranks per ballot type are set so the voter-device target and gas costs ([ADR-0042](0042-ballots-stay-on-chain.md)) hold.
3. **Verifier target.** Re-verifying and tallying an election of a reference size completes within a stated time on published reference hardware (values ❓). The resulting verifier hardware requirements are published.
4. **Proof setting.** Both `ZkComputeLoad` settings are benchmarked against targets 1 and 3, and ADR-0031 is revisited if verification cost dominates.
5. **Hosting requirements** for web clients (COOP/COEP headers or `coordinator.js` at the web root) are published as client obligations.

## Consequences

- **Positive:** ballot sizes and the proof setting are chosen on measured numbers; organizers and verifiers know what hardware they need.
- **Negative:** benchmarking work before v1; some large ballot configurations may be ruled out.

## Related

- [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption), [ballot-types.md §3](../protocols/ballot-types.md#3-open-questions)
