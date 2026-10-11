# ADR-0007: Extensible ballot-type registry

- **Status:** Accepted · Refined by [ADR-0025](0025-v1-ballot-feature-scope.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

The legacy prototype hard-coded two election types: type 0 (0/1 entries with min/max per candidate group) and type 1 (share-weighted). Rayshomar intends to support every standard ballot type eventually.

## Decision

A **ballot type** is a pluggable definition with:

| Element | Meaning |
|---|---|
| `id` and parameter schema | e.g. candidates, groups, k, min/max, weight rules |
| Encoding | How choices map to a vector of encrypted unsigned integers and their bit widths |
| Client-side validation | Plain checks the encryption module runs before encrypting |
| Homomorphic validity predicate | Used for sanitization ([ADR-0004](0004-homomorphic-ballot-sanitization.md)) |
| Tally function | Default: element-wise sum of sanitized vectors |
| Result decoding | From the decrypted tally to the published result |

Ballot types live in a shared `protocol` crate used by the WASM modules, Core-API and the CLI. The BBSC stores the type `id` and a hash of its parameters. The initial catalog (single choice; k-of-n with groups; weighted; score; ranked) is specified in [ballot-types.md](../protocols/ballot-types.md).

## Consequences

- **Positive:** a new ballot type is one module plus one doc section; all parts agree on encoding by construction.
- **Negative:** bit widths must be chosen so tallies cannot overflow (maximum voters × maximum weight × maximum value).
- **Follow-ups:** ranked-choice methods with non-additive tallies (e.g. IRV) are ❓ open.

## Related

- [ballot-types.md](../protocols/ballot-types.md)
