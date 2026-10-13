# ADR-0034: Authorities approve the verifier set; at least two attestations

- **Status:** Accepted · Refined by [ADR-0061](0061-authorities-approve-the-election-parameters.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0018](0018-tally-attestations-before-decryption.md) (*k* ≥ 1 becomes *k* ≥ 2; the verifier set is confirmed by the authorities instead of chosen by the Interface alone)

## Context

[ADR-0018](0018-tally-attestations-before-decryption.md) let the Interface choose the verifier set and *k*, with *k* = 1 allowed. "Core-API MUST NOT be a verifier" can only exclude Core's operator address. The [2026-10-11 review, SEC-04](../reviews/2026-10-11-security-ux-review.md#sec-04-the-interface-chooses-the-verifiers-and-k) found that a single party, for example the company that runs both the Interface and Core, can name a verifier it controls and reopen the decryption-oracle attack (T18).

Options considered: authorities approve the set with *k* ≥ 2; authorities act as the verifiers themselves; the Interface keeps choosing but *k* ≥ 2 and verifier identities are published.

## Decision

- The Interface **proposes** the verifier set (addresses), *k* and `min_counted` ([ADR-0033](0033-attestations-re-verify-every-ballot.md)). They are **DKG session parameters**, recorded on the BBSC at deployment.
- In DKG round 0, each authority's key-holder agent ([ADR-0032](0032-native-key-holder-agent.md)) shows these parameters, with any names the organizer supplied, and signs them as part of its round-0 message. An authority that disagrees does not join, and the DKG aborts ([ADR-0038](0038-dkg-abort-ends-attempt.md)).
- **k ≥ 2** is required. **Proposed:** *k* = 1 is accepted only with the `insecure-dev` backend, for development and tests.
- Before decrypting, the agent checks that the attestations come from the set it approved.

## Consequences

- **Positive:** no single party can appoint all attesting verifiers without the authorities seeing and accepting them.
- **Negative:**
  - Organizers must recruit at least two independent verifiers with native compute.
  - Authorities take on judging whether the verifiers are independent; who stands behind an address remains a social check.
- **Follow-ups:** how the Interface presents verifier identities; whether verifier names go on chain.

## Related

- [threshold-decryption.md §3](../protocols/threshold-decryption.md#3-tally-attestations), [key-generation.md §1](../protocols/key-generation.md#1-parties-and-parameters), [security model T19](../security-model.md#4-threats-and-mitigations)
