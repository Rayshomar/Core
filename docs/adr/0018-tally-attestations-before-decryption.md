# ADR-0018: Tally attestations before threshold decryption

- **Status:** Accepted · Refined by [ADR-0053](0053-deadline-schedule.md) · Amended by [ADR-0033](0033-attestations-re-verify-every-ballot.md), [ADR-0034](0034-authorities-approve-verifiers.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0014](0014-interface-driven-governance.md) (a new party gates opening the decryption window)

## Context

A coordinator could post an individual ballot disguised as the "cipher tally" and trick key holders into decrypting it ([security model T18](../security-model.md#4-threats-and-mitigations)). Core-API is the coordinator and also holds a share ([ADR-0006](0006-core-api-holds-one-key-share.md)). Key holders run in the browser ([ADR-0017](0017-key-holders-run-in-browser.md)), so they cannot recompute the tally themselves. That needs FHE computation, which the TFHE-rs WASM API lacks.

## Decision

Verification of the cipher tally is **mandatory** and is provided by **attestations**:

1. The election configuration names a **verifier set** (addresses) and a number **k ≥ 1** of required attestations. The Interface chooses them; **Core-API MUST NOT be a verifier**.
2. After Core posts the cipher tally, each verifier independently recomputes it from the counted ballots on chain and the EvK (`rayshomar-cli verify-tally`). If it matches, the verifier posts `attestTally(tally_hash)` to the BBSC.
3. The BBSC opens the decryption window only after **k** attestations for the posted `tally_hash`.
4. The decryption module MUST check on chain that the window is open for exactly the tally it is about to decrypt, and refuse otherwise.

## Consequences

- **Positive:** T18 is closed for browser authorities, and the check is enforced on chain rather than by convention.
- **Negative:**
  - A new trusted party: if all *k* attesting verifiers collude with Core, T18 reappears (new threat T19). Organizers should choose independent verifiers and *k ≥ 2* for high-stakes elections.
  - Verifiers need native compute and the EvK.
  - Finishing gains a step, so liveness also depends on *k* verifiers.
- **Follow-ups:**
  - How verifiers submit transactions (**Proposed:** their own accounts, since they are technical parties).
  - A deadline for attestations, after which the attempt becomes Failed.

## Related

- [threshold-decryption.md §3](../protocols/threshold-decryption.md#3-tally-attestations), [contracts/Design.md](../../contracts/Design.md)
