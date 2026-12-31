# Rayshomar-Core

**Rayshomar-Core** is the cryptography and blockchain core of **Rayshomar**, an online voting system that aims to be secure, private, transparent and decentralized at the same time. Here is how it works:
- Ballots are encrypted on the voter's device with fully homomorphic encryption (TFHE, by Zama), each with a zero-knowledge proof that it is well formed.
- Ballots are counted **while still encrypted**.
- Only the final tally is decrypted, and only jointly by a threshold of key holders.
- Everything is recorded on a public blockchain bulletin board, so anyone can verify the result.

> **Project status: implementation starting.** The architecture is documented and decided (see [docs/](docs/overview.md)). The Cargo workspace, CI, Docker setup and requirement-ID check exist; `src/` holds a Core-API skeleton, and the `protocol`, `cli` and `wasm/*` crates and the contracts are also under implementation being started.

## Documentation

Start with **[docs/overview.md](docs/overview.md)**: what Rayshomar and Rayshomar-Core are, how Core relates to the proprietary Interface, the parts of this repository, the election life cycle, and the glossary.

| Document | Content |
|---|---|
| [docs/overview.md](docs/overview.md) | The big picture, life cycle, notation and glossary |
| [docs/security-model.md](docs/security-model.md) | Trust assumptions, threats, guarantees and limits |
| [docs/adr/](docs/adr/README.md) | Why things are the way they are: the [base architecture](docs/adr/Base_Architecture.md) and later decision records (ADRs) |
| [docs/protocols/](docs/protocols/) | Ballot types, eligibility, ballot submission, key generation, threshold decryption, data formats |
| [wasm/Design.md](wasm/Design.md) | Client-side WASM modules and their native crate interfaces |
| [cli/Design.md](cli/Design.md) | Native CLI and key-holder agent · [Run the CLI](cli/README.md) |
| [contracts/Design.md](contracts/Design.md) | BBSC, SAC, PSC and DSC smart contracts |
| [src/Design.md](src/Design.md) | Core-API service |
| [db/Design.md](db/Design.md) | Database schema and data life cycle |

## Repository layout

```
docs/        overview, security model, base architecture and ADRs, protocol specs
src/         Core-API (Rust, axum) — skeleton today
protocol/    shared Rust crate used by the WASM modules, the CLI and Core-API
cli/         rayshomar-cli, native registration and no-chain voting
wasm/        client-side WebAssembly modules: signing, dkg, encryption, decryption
contracts/   Solidity smart contracts (Foundry)
db/          PostgreSQL dev stack, schema and migrations
scripts/     repository tooling (requirement-ID check)
research/    standalone experiments outside the workspace (tally-determinism: FEAS-03 harness)
```

The [ERC-4337 feasibility harness](research/erc4337/README.md) is a separate Foundry project for FEAS-05.

## Quick start (development)

Requirements:
- [rustup](https://rustup.rs/). The first `cargo` call installs the toolchain pinned in `rust-toolchain.toml`. A fresh installation includes `rustfmt`, Clippy, offline Rust documentation and the `wasm32-unknown-unknown` target.
- Docker (PostgreSQL, and optionally Core-API).
- [Foundry](https://book.getfoundry.sh/) for the contracts.
- Python 3 (standard library only) for the requirement-ID check.

```bash
# 1. Database (PostgreSQL + pgAdmin)
(cd db && docker compose up -d)
export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db

# 2. Rust workspace
cargo build --workspace
cargo test --workspace          # needs DATABASE_URL (role with CREATEDB)
cargo run                       # Core-API on 0.0.0.0:4591, Swagger UI at /docs

# 3. Contracts
(cd contracts && forge build && forge test)

# 4. Or PostgreSQL + Core-API in Docker
cp .env.example .env && docker compose up --build
```

The full list of checks CI runs, with the command for each, is in [CONTRIBUTING.md](CONTRIBUTING.md#ci). Each part has its own README with details: [src/](src/README.md), [contracts/](contracts/README.md), [wasm/](wasm/README.md), [db/](db/README.md).

> The repository builds against crates.io. To use a private registry mirror, put the source replacement in your own `~/.cargo/config.toml`, never in the repository; see [CONTRIBUTING.md](CONTRIBUTING.md#package-mirror).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Design changes start with an [ADR](docs/adr/README.md).

## License

See [LICENSE](LICENSE).

For repository instructions and the Graphify workflow, see [AGENTS.md](AGENTS.md).
