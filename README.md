# Rayshomar-Core

**Rayshomar-Core** is the cryptography and blockchain core of **Rayshomar**, an online voting system that aims to be secure, private, transparent and decentralized at the same time. Here is how it works:
- Ballots are encrypted on the voter's device with fully homomorphic encryption (TFHE, by Zama), each with a zero-knowledge proof that it is well formed.
- Ballots are counted **while still encrypted**.
- Only the final tally is decrypted, and only jointly by a threshold of key holders.
- Everything is recorded on a public blockchain bulletin board, so anyone can verify the result.

> **Project status: implementation starting.** The architecture is documented and decided (see [docs/](docs/overview.md)). `src/` holds a Core-API skeleton. The contracts and WASM modules are not implemented yet.

## Documentation

Start with **[docs/overview.md](docs/overview.md)**: what Rayshomar and Rayshomar-Core are, how Core relates to the proprietary Interface, the parts of this repository, the election life cycle, and the glossary.

| Document | Content |
|---|---|
| [docs/overview.md](docs/overview.md) | The big picture, life cycle, notation and glossary |
| [docs/security-model.md](docs/security-model.md) | Trust assumptions, threats, guarantees and limits |
| [docs/adr/](docs/adr/README.md) | Why things are the way they are: the [base architecture](docs/adr/Base_Architecture.md) and later decision records (ADRs) |
| [docs/protocols/](docs/protocols/) | Ballot types, eligibility, ballot submission, key generation, threshold decryption, data formats |
| [wasm/Design.md](wasm/Design.md) | Client-side WASM modules and `rayshomar-cli` |
| [contracts/Design.md](contracts/Design.md) | BBSC, SAC, PSC and DSC smart contracts |
| [src/Design.md](src/Design.md) | Core-API service |
| [db/Design.md](db/Design.md) | Database schema and data life cycle |

## Repository layout

```
docs/        overview, security model, base architecture and ADRs, protocol specs
src/         Core-API (Rust, axum) — skeleton today
contracts/   Solidity smart contracts (Foundry)
wasm/        client-side WebAssembly modules (planned)
db/          PostgreSQL dev stack, schema and migrations
```

## Quick start (development)

Requirements: Rust (edition 2024 toolchain), Docker, [Foundry](https://book.getfoundry.sh/). For WASM work later: the `wasm32-unknown-unknown` target and `wasm-pack`.

```bash
# 1. Database (PostgreSQL + pgAdmin)
cd db && docker compose up -d && cd ..

# 2. Core-API (skeleton) — listens on 0.0.0.0:4591, Swagger UI at /docs
export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db
cargo build
cargo run

# 3. Contracts
cd contracts && forge build && forge test
```

Each part has its own README with details: [src/](src/README.md), [contracts/](contracts/README.md), [wasm/](wasm/README.md), [db/](db/README.md).

> The repository builds against crates.io. To use a private registry mirror, put the source replacement in your own `~/.cargo/config.toml` (or `$CARGO_HOME/config.toml`), never in the repository:
>
> ```toml
> [source.crates-io]
> replace-with = "mirror"
>
> [source.mirror]
> registry = "sparse+https://nexus.example.com/repository/crates-proxy/"
> ```
>
> The CI runner gets the same file through a file-type CI/CD variable written to `$CARGO_HOME/config.toml`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Design changes start with an [ADR](docs/adr/README.md).

## License

See [LICENSE](LICENSE).
