# ADR-0060: Properties and limits from the foundations paper

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0059](0059-foundations-paper-properties-and-notation.md) (completes the mapping of the paper's properties)

## Context

[ADR-0059](0059-foundations-paper-properties-and-notation.md) matched the security model's properties with the [foundations paper](../foundations.md)'s where both name the same property. The [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md) also found:

- **Properties only the paper names** (review §4.4, A1–A9): fairness, accountability, Byzantine resilience, coercion resistance, neutrality, robustness, accessibility, generality and cost-effectiveness.
- **Fairness holds but is unstated** (D3), so its leftovers are not recorded.
- **Verification is attested, not enforced** (D8). The paper's bulletin board verifies proofs and combines partials itself. Ours relies on *q* verifiers.
- **Quantum exposure of published data** (D1, D2):
  - the DKG's point-to-point payloads are published under X25519, which a future quantum computer breaks;
  - whether the TFHE-rs ballot proofs stay zero-knowledge against such a computer is unknown.
- **Neutrality of the maintainers** (D7). Who signs the release manifest is not defined.

## Decision

1. **New security properties** ([security model §3](../security-model.md#3-security-properties)):
   - **S13 Fairness:** no partial result is revealed before voting ends. Leftovers:
     - turnout per credential is public in real time;
     - *t* colluding key holders can decrypt a running sum at any time.
   - **S14 Accountability:** misbehavior that breaks S2–S8 can be detected from public data and attributed to a party, because every action that affects the outcome is a signed on-chain transaction of a named party. Known gaps: T6, T21, and DKG blame (depends on the backend).
   - **S15 Fault tolerance (Byzantine resilience):**
     - privacy holds against fewer than *t* corrupt key holders;
     - correctness holds against any number of them;
     - liveness needs all *n* key holders in the DKG and at least *t* at Finishing.
   - **S16 Coercion resistance:** listed as **not provided**. Re-voting resists only weakly ([ADR-0046](0046-revoting-coercion-limits.md)).
2. **Not security properties:**
   - **Generality** and **cost-effectiveness** are design goals, stated in [overview §1](../overview.md#1-what-is-rayshomar).
   - **Neutrality** is stated there as a governance goal. Who signs the release manifest, and whether a signer must be independent of the Core operator, stays an open question ❓ ([ADR-0044](0044-signed-release-manifest.md)).
   - **Robustness** is the threat model as a whole.
   - **Accessibility** is the Interface's responsibility; Core contributes the aided payment mode and device targets ([ADR-0048](0048-performance-targets-before-v1.md)).

   The paper's callouts mark these.
3. **Attested verification is stated** as a limitation:
   - correctness rests on the *q* verifiers not all colluding with Core-API;
   - a false attestation is found only after decryption.

   Research item ❓: succinct on-chain verification, for example a zkVM proof that a batch of ballot proofs verifies, checked by the BBSC.
4. **Quantum exposure is stated** as threat T33, "harvest now, decrypt later":
   - ❓ research into post-quantum encryption of DKG payloads, for example X25519 combined with ML-KEM-768, in [key generation §8](../protocols/key-generation.md#8-open-questions);
   - ❓ whether the TFHE-rs proofs are statistically zero-knowledge;
   - the security model lists the post-quantum status of each published object.

## Consequences

- **Positive:**
  - The security model covers every property in the paper's catalog: as a property, as a limitation, or as a goal outside security.
  - Two threats that the design had not named are now recorded.
- **Negative:**
  - S13, S14 and S15 add no mechanism. They state what the design already gives, and its gaps.
  - T33 has no mitigation yet.
- **Follow-ups:**
  - the research items above;
  - D5 (relay receipts) closes one accountability gap ([ADR-0062](0062-signed-submission-receipts.md)).

## Related

- [security model](../security-model.md), [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md), [ADR-0061](0061-authorities-approve-the-election-parameters.md), [ADR-0063](0063-client-portability-and-conformance.md)
