# ADR-0008: One bulletin-board abstraction for EVM chains and no-chain mode

- **Status:** Accepted · Refined by [ADR-0026](0026-erc4337-infrastructure.md) · Amended by [ADR-0035](0035-no-chain-mode-for-tests-only.md), [ADR-0052](0052-chain-operators-and-sequencers.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

Customers differ: some want a public chain for neutrality, some need a permissioned consortium chain, and development and low-stakes uses want no chain at all.

## Decision

Rayshomar-Core targets **public EVM L2s, public EVM L1, permissioned EVM chains, and a no-chain mode**:

- Core-API talks to the bulletin board only through a `BulletinBoard` abstraction, with two implementations: **EVM** (all EVM targets) and **DB** (no-chain mode).
- The contracts are chain-agnostic EVM. They use chain features such as the P-256 precompile when present and fall back otherwise.
- The no-chain board is an append-only, hash-chained log in the Core DB, signed by Core.

## Consequences

- **Positive:** one code path for every election flow; tests can run without a chain.
- **Negative:**
  - The contracts cannot assume a particular EntryPoint deployment or precompile.
  - Permissioned chains need the operator to provide an EntryPoint, a bundler and possibly a P-256 verifier.
  - No-chain results lack public verifiability and must be labelled as such.
- **Follow-ups:** specify the DB board's hash-chaining and signature format in [data-formats.md](../protocols/data-formats.md).

## Related

- [ADR-0009](0009-configurable-ballot-data-storage.md), [contracts/Design.md](../../contracts/Design.md), [src/Design.md](../../src/Design.md)
