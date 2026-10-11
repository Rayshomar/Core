# ADR-0029: Repository layout — keep part directories

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0015](0015-native-cli-for-direct-participation.md)

## Context

The Rust workspace will contain Core-API, a shared `protocol` crate, the CLI and four WASM module crates.

## Decision

Keep the part-based layout:
- `src/` stays the Core-API crate at the workspace root;
- the shared crate goes in **`protocol/`** and the CLI in **`cli/`**;
- modules go in `wasm/<module>/`;
- `contracts/` and `db/` stay as they are.

## Consequences

- **Positive:** matches the documented parts; no documentation paths change.
- **Negative:** the root `Cargo.toml` is both a package and the workspace manifest, which is less conventional than a `crates/` directory.

## Related

- [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving)
