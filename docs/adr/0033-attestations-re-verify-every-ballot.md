# ADR-0033: Tally attestations re-verify every ballot, with a minimum counted set

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0018](0018-tally-attestations-before-decryption.md) (what an attestation asserts; a new precondition for decryption)

## Context

Under [ADR-0018](0018-tally-attestations-before-decryption.md) a verifier rebuilt the counted list from the *verified* / *rejected* flags that Core posts. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found that this lets Core alone defeat the attestations:

- **[SEC-02](../reviews/2026-10-11-security-ux-review.md#sec-02-verifiers-trust-the-verification-flags-posted-by-core):** after the voting window, Core flags every ballot except one as rejected and posts a "tally" of that one ballot. Honest verifiers recompute it, find a match and attest; honest key holders then decrypt that voter's ballot. Core could also reject a chosen subset to shift the result, or accept a ballot with a bad proof.
- **[PRIV-02](../reviews/2026-10-11-security-ux-review.md#priv-02-there-is-no-minimum-anonymity-set):** even honestly, a tally of one or two ballots reveals how those voters voted.

Options considered: re-verification with a minimum counted set; re-verification only; a challenge window for rejections; a cap on the share of rejected ballots.

## Decision

1. **An attestation covers the counted set, not only the arithmetic.** Before attesting, a verifier:
   - fetches the attempt's ballots and re-verifies the proof of every ballot that can affect the counted list: under `single`, every ballot of the leaf; under `last_counts`, the leaf's ballots from newest to oldest until the first valid one ([ADR-0040](0040-per-credential-ballot-cap.md));
   - derives the counted list from its own results and the re-voting policy;
   - recomputes the sanitized tally;
   - attests only if both its counted list and its tally hash equal the posted ones.
2. **Minimum counted ballots.** Each election has `min_counted`. The BBSC refuses to open the decryption window, and the key-holder agent ([ADR-0032](0032-native-key-holder-agent.md)) refuses to decrypt, when the counted list has fewer entries. **Proposed:** a protocol-wide floor (value ❓) that elections may raise but not lower.
3. **Proposed:** a verifier that finds a wrong flag publishes a signed report (its own result per ballot index), so the disagreement is visible.

## Consequences

- **Positive:**
  - Core can no longer shrink or reshape the counted set unless all *k* attesting verifiers lie.
  - Tallies too small to hide individual votes are never decrypted.
- **Negative:**
  - Verifiers now verify every relevant proof, which multiplies the cost of `ZkComputeLoad::Verify` ([ADR-0031](0031-zk-compute-load-verify.md), review FEAS-04).
  - A wrong flag now blocks decryption, so the attempt fails at the attestation deadline. That is a liveness cost, but a visible one.
  - An election with fewer voters than `min_counted` cannot produce a result; the Interface must warn organizers at creation.
- **Follow-ups:** the floor value; published verifier hardware requirements; the format of verifier reports.

## Related

- [ADR-0034](0034-authorities-approve-verifiers.md), [threshold-decryption.md §3](../protocols/threshold-decryption.md#3-tally-attestations), [security model T18, T22](../security-model.md#4-threats-and-mitigations)
