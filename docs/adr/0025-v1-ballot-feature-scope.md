# ADR-0025: v1 scope — no elimination methods; Benaloh challenge later

- **Status:** Accepted · Refined by [ADR-0058](0058-seeded-encryption-for-benaloh.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0007](0007-extensible-ballot-type-registry.md)

## Context

- Elimination and pairwise ranked methods (IRV, STV, Condorcet) need either multiple decryption rounds, very heavy FHE circuits, or a different encoding.
- A Benaloh challenge would give voters a cast-as-intended check (S11), but depends on deterministic re-encryption from a seed in TFHE-rs, which is not yet verified.

## Decision

- **v1 ships additive ballot types only:** single choice, multi-choice (incl. weighting), score, and positional ranked (Borda). Elimination and pairwise methods are deferred.
- **No Benaloh challenge in v1**, but the encryption module keeps a hook for an "audit this encryption" mode.

## Consequences

- **Positive:** a smaller v1; the state machine stays linear.
- **Negative:** no IRV/STV/Condorcet customers in v1; cast-as-intended relies on pinned WASM hashes only.
- **Follow-ups:**
  - Evaluate the pairwise-matrix encoding (additive; supports Condorcet methods) as the cheapest next step.
  - Verify TFHE-rs support for seeded encryption.

## Related

- [ballot-types.md §2.5](../protocols/ballot-types.md#25-elimination-and-pairwise-methods), [security model S11](../security-model.md#3-security-properties)
