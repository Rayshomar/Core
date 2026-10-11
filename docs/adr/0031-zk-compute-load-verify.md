# ADR-0031: ZK proofs optimized for voter devices

- **Status:** Accepted · Refined by [ADR-0048](0048-performance-targets-before-v1.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

TFHE-rs lets the prover choose `ZkComputeLoad`, which shifts work between building the proof (the voter's device) and verifying it (Core-API and auditors).

## Decision

Ballots are proven with **`ZkComputeLoad::Verify`**: proving is lighter on the voter's device and verification is heavier on Core-API and verifiers. The setting is recorded in the BBSC configuration.

## Consequences

- **Positive:** better experience on low-end phones.
- **Negative:** Core-API, verifiers and auditors spend more CPU per ballot; full audits of large elections take longer.
- **Follow-ups:** benchmark both settings; revisit if verification cost dominates.

## Related

- [ballot-submission.md §1](../protocols/ballot-submission.md#1-the-ballot-payload)
