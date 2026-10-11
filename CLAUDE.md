# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Rayshomar-Core is a blockchain-based secure voting system backend. It serves as:
- **API Bridge** — Blockchain NaaS (Network as a Service) management
- **Cryptography Utility Oracle** — Ballot validity, encryption/decryption, key generation, tally calculations
- **Key Coordinator** — Manages WASM modules, key generation, election lifecycle

## Architecture

### Core Modules

- **src/** — Main Rust API (Axum web framework) with three layers:
  - Authentication & Authorization
  - Blockchain (account management, contract deployment/interaction, data fetching)
  - Business Logic (election lifecycle, key generation, vote storage)
  - Cryptography (TFHE-based encryption, ballot/decryption validity, tally operations)

- **contracts/** — Smart contract definitions (see `contracts/Design.md` for details)

- **wasm/** — WebAssembly modules served by the API (see `wasm/Design.md` for details)

- **database/** — PostgreSQL schemas and migrations (Docker setup via `docker-compose.yml`)

### Election Flow

1. **Prepare** — Generate public keys for voters, deploy necessary contracts, initialize data
2. **Election Start** — Fetch election data from MainAPI, save to DB, deploy contracts
3. **Voting** — Voters submit encrypted ballots via blockchain contracts
4. **Tally** — Partial decryption and tally calculation using cryptographic operations

## Development Commands

```bash
# Build
cargo build

# Run
cargo run

# Tests
cargo test
cargo test --lib
cargo test --test <test-name>

# Format
cargo fmt

# Lint
cargo clippy

# Database setup
cd database && docker-compose up -d
```

## Key Dependencies

- **axum** — Web framework
- **tokio** — Async runtime
- **sqlx** — Database access with PostgreSQL driver
- **tfhe** — Homomorphic encryption (boolean, shortint, integer, zk-pok features)
- **utoipa** — OpenAPI/Swagger documentation
- **serde/serde_json** — Serialization

## Database

PostgreSQL instance defined in `database/docker-compose.yml`. Environment variables for connection are loaded via `dotenvy`.

## Design Documents

- `src/Design.md` — API and core logic architecture
- `contracts/Design.md` — Smart contract design
- `wasm/Design.md` — WASM module design

## Testing

Tests are in `tests/`. Expected test values documented in `tests/EXPECTED_VALUES.md`.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- For codebase questions, first run `graphify query "<question>"` when graphify-out/graph.json exists. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
