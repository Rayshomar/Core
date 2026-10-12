# ADR-0049: Authority calls name their party; ballot statuses are write-once

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0040](0040-per-credential-ballot-cap.md) (older ballots under newest-first verification are marked `skipped`, not `superseded`)
- **Refines:** [ADR-0026](0026-erc4337-infrastructure.md) (authority calls through the shared SAC), [ADR-0037](0037-core-partial-first-attested-results.md) (partials are counted per party), [ADR-0012](0012-configurable-revoting-policy.md) ("superseded" is derived, not stored)

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found two gaps in the BBSC's bookkeeping. The decisions taken since make both matter more:

- **[SEC-14](../reviews/2026-10-11-security-ux-review.md#sec-14-role-checks-rest-on-the-sac-alone):** authority calls (`postDkgMessage`, `postPartialDecryption`) all arrive from the shared SAC and carry no party, and `submitBallot` cannot tell a voter leaf from an authority leaf. Since [ADR-0037](0037-core-partial-first-attested-results.md), the BBSC must count posted partials (`fail()` only if fewer than *t*) and accept authority partials only after Core's. As written, one authority could post several partials and block `fail()`, and a SAC bug would let an authority vote.
- **[SEC-15](../reviews/2026-10-11-security-ux-review.md#sec-15-verification-flags-are-not-write-once):** `postVerification` can overwrite a status. Under `single`, Core could reject ballot 1, let the voter submit ballot 2, then flip ballot 1 to `verified`. Since [ADR-0033](0033-attestations-re-verify-every-ballot.md) verifiers catch this and the attempt fails, but the public record becomes inconsistent. "Superseded" also had three meanings: set by the BBSC at submission (not final, because the older ballot counts again if the newer one is rejected), "replaced by the counted ballot", and, since [ADR-0040](0040-per-credential-ballot-cap.md), "not verified because a newer ballot is valid". Core, verifiers, the CLI and the BBSC could derive different counted lists from them.

Options considered:
- for SEC-14: leaf-bound authority calls; separate SACs per role; separate Merkle trees per role. Only the first lets the BBSC tell authorities apart.
- for SEC-15: write-once statuses; corrections allowed until the tally, each logged; documenting the current behavior.

## Decision

1. **Authority calls name their leaf.** Every BBSC function an authority calls takes the caller's `leaf` as its first argument, for example `postDkgMessage(leaf, round, to, data)` and `postPartialDecryption(leaf, data)`. The SAC already checks that the call data carries the signer's leaf. The BBSC:
   - accepts an authority call only if `leaf` is in its party list, and records it under that party's index;
   - records at most one partial decryption per party, and counts partials by distinct party;
   - refuses `submitBallot` and `submitBallotDirect` for a leaf in the party list.
2. **Ballot statuses are write-once.** A ballot record is `pending` from submission. Core-API then sets exactly one final status with `postVerification`:
   - `verified`;
   - `rejected(reason)`;
   - `skipped`: not verified, because a newer ballot of the same leaf is already `verified` (newest-first order, [ADR-0040](0040-per-credential-ballot-cap.md)). Core passes that newer ballot's index, and the BBSC checks that it belongs to the same leaf, is newer and is `verified`. `skipped` exists only under `last_counts`.

   The BBSC refuses any change to a final status.
3. **"Superseded" and "counted" are derived, never stored.** Every party computes the counted list from the final statuses and the re-voting policy with one rule:
   - `single`: the leaf's `verified` ballot (the BBSC accepts a further ballot only after rejections, so there is at most one);
   - `last_counts`: the leaf's newest `verified` ballot. The leaf's other ballots are *superseded*.

## Consequences

- **Positive:**
  - Partials are counted by party, so ADR-0037's `fail()` rule is sound.
  - Even with a SAC bug, a voter leaf cannot post as an authority, and an authority leaf cannot vote.
  - A final status never changes, and everyone derives the counted list with the same rule.
- **Negative:**
  - Core-API cannot correct a wrong status. The verifiers then refuse to attest and the attempt fails at the attestation deadline, as [ADR-0033](0033-attestations-re-verify-every-ballot.md) already accepts.
  - Authority calls and verification batches carry slightly more call data.
- **Follow-ups:** the exact function and event layout, in NatSpec.

## Related

- [contracts/Design.md §2.3–2.4](../../contracts/Design.md#23-functions-conceptual), [ballot-submission.md §4–5](../protocols/ballot-submission.md#4-re-voting-and-rejections), [security model S3, T12, T22](../security-model.md#4-threats-and-mitigations)
