# ADR-0058: Seeded encryption is available for the later Benaloh challenge

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0025](0025-v1-ballot-feature-scope.md) (closes its follow-up "Verify TFHE-rs support for seeded encryption")

## Context

[ADR-0025](0025-v1-ballot-feature-scope.md) deferred the Benaloh challenge (cast-as-intended, S11) after v1, partly because it needs deterministic re-encryption from a seed, and TFHE-rs support for that was unverified. The [2026-10-11 review, FEAS-07](../reviews/2026-10-11-security-ux-review.md#feas-07-seeded-encryption-exists) found that TFHE-rs 1.8.1 offers `build_with_proof_packed_seeded` in both Rust and the JS API: deterministic encryption of a proven list from a seed.

## Decision

- ADR-0025's follow-up is closed: the library supports what a Benaloh challenge needs.
- The challenge stays after v1, as ADR-0025 decided. The encryption module's hook ([wasm/Design.md §6](../../wasm/Design.md#6-module-encryption)) plans for seeded encryption.

## Consequences

- **Positive:** one fewer unknown for cast-as-intended.
- **Negative:** none. The challenge flow itself still needs a design after v1.

## Related

- [security model S11](../security-model.md#3-security-properties)
