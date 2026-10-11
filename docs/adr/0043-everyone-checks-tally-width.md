# ADR-0043: Verifiers and key holders recompute the minimum tally width

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Core-API computes the tally width *W* at Starting and records it on the BBSC ([ballot types §1.2](../protocols/ballot-types.md#12-widening-and-overflow)). The [2026-10-11 review, SEC-11](../reviews/2026-10-11-security-ux-review.md#sec-11-nobody-checks-the-tally-width) found that nobody checks it:

- if *W* is too small, by mistake or on purpose, counts silently wrap around modulo 2^*W*;
- the tally is deterministic, so verifiers reproduce the same wrapped value and attest to it;
- the decryption module checked only that *T* has the recorded width, not that the width is enough.

Options considered: everyone recomputes the minimum *W*; the BBSC checks *W* from counts in its configuration; a fixed, generous *W* per ballot type.

## Decision

- Tally verifiers (`verify-tally`, `attest-tally`), `rayshomar-cli verify` and the key-holder agent ([ADR-0032](0032-native-key-holder-agent.md)) each compute the minimum *W* from public data:
  - `N_max`: the number of voter leaves in the published leaf list;
  - `weight_max`: the largest weight in that list;
  - `value_max`: from the ballot type and its parameters.
- If the recorded *W* is smaller, a verifier does not attest, the agent does not decrypt, and `verify` reports an error.

## Consequences

- **Positive:** an overflowing tally can no longer pass the attestation gate; the check costs almost nothing.
- **Negative:** each ballot type must define `value_max` precisely, so every implementation computes the same minimum.

## Related

- [ADR-0007](0007-extensible-ballot-type-registry.md) (bit widths must prevent overflow), [ADR-0033](0033-attestations-re-verify-every-ballot.md), [security model T29](../security-model.md#4-threats-and-mitigations)
