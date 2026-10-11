# ADR-0004: Enforce ballot rules by homomorphic sanitization

- **Status:** Accepted · Refined by [ADR-0024](0024-ballot-rejection-and-invalid-count.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

A ballot must follow its type's rules, e.g. "choose at most 3 of 10" or "group sums between min and max". TFHE's ZK proof of knowledge (`ProvenCompactCiphertextList`) proves only that each encrypted value is well-formed within its declared bit width and is bound to given metadata. It **cannot** prove arithmetic rules across values.

The legacy prototype in `src/handlers/vote.rs` checked the rules by decrypting comparison results with a server-held `ClientKey`. That breaks ballot privacy and contradicts [P3](0003-core-design-principles.md).

Options considered:
1. **Homomorphic sanitization:** compute an encrypted validity bit and multiply it into the ballot.
2. Threshold-decrypt only the validity bit of each ballot: needs an authority round per ballot and reveals which ballots were invalid.
3. A custom ZK circuit proving the rules: strongest, but research-heavy, with no off-the-shelf support for TFHE ciphertexts.
4. Range proofs only, leaving rule enforcement as an open problem.

## Decision

We will use **homomorphic sanitization**:

1. For each counted ballot `ct`, Core-API evaluates the ballot type's validity predicate homomorphically, giving an encrypted bit `v = Valid(ct)`.
2. It replaces the ballot by `ct' = v · ct` (or `v.select(ct, 0)`), so an invalid ballot becomes an encryption of all zeros.
3. The cipher tally is the sum of all `ct'`.

The BBSC's *verified* flag records only that the ZK proof was checked (well-formedness and binding). Validity predicates are defined per ballot type in [ballot-types.md](../protocols/ballot-types.md).

## Consequences

- **Positive:**
  - no per-ballot decryption;
  - nobody learns which ballots were invalid;
  - the computation is deterministic, so anyone holding the public EvK can recompute the cipher tally from on-chain ballots ([P6](0003-core-design-principles.md)).
- **Negative:**
  - Computing on ciphertexts needs the TFHE **server key (EvK)**, so key generation must produce an EvK as well as the EK, which makes DKG heavier.
  - Sanitization costs several PBS operations per ballot, so Core needs scalable compute.
  - A voter gets no signal that their ballot was invalid, so the encryption module MUST validate choices on the client before encrypting.
- **Follow-ups:** decide whether results should include an encrypted count of invalid ballots (**Proposed**: sum of `1 − v`).

## Related

- [ADR-0005](0005-pluggable-threshold-key-protocol.md), [ADR-0007](0007-extensible-ballot-type-registry.md), [security model S5](../security-model.md#3-security-properties)
