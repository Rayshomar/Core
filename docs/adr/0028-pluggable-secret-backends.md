# ADR-0028: Pluggable secret backends for Core keys

- **Status:** Accepted · Refined by [ADR-0045](0045-key-material-excluded-from-backups.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0006](0006-core-api-holds-one-key-share.md)

## Context

Core-API needs a key-encryption key (KEK) for its DSK share and operator keys per chain. Deployments differ in which secret stores are available.

## Decision

Core-API uses **one signer / key-wrapping interface with pluggable backends**:
- environment or file for development;
- Vault, cloud KMS or HSM adapters for production, chosen per deployment.

## Consequences

- **Positive:** works wherever Core is hosted; the strongest available protection can be used per deployment.
- **Negative:** more adapters to build and test; the security of a deployment depends on its configured backend.

## Related

- [src/Design.md §8](../../src/Design.md#8-keys-and-secrets)
