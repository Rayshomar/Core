# Core-API

How to build and run Core-API. **Design:** [Design.md](Design.md). **Endpoint reference:** Swagger UI at `/docs` of a running instance.

> The current code is the **legacy prototype** (server-side FHE). It runs, but it does not follow the target design. See [Design.md §12](Design.md#12-legacy-prototype-in-src).

## Requirements
- Rust toolchain supporting edition 2024
- A running PostgreSQL with the legacy schema: see [db/README.md](../db/README.md)

## Configuration
| Variable | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | yes | e.g. `postgresql://parsa:parsa@127.0.0.1:5432/crypto_db`; may be put in a `.env` file (loaded with `dotenvy`) |

The listen address is currently fixed to `0.0.0.0:4591`. The target configuration is listed in [Design.md §10](Design.md#10-configuration-proposed).

## Build, run, test
```bash
cargo build                 # sqlx::query! macros need DATABASE_URL (or offline .sqlx data) at build time
cargo run                   # → http://localhost:4591/docs
cargo fmt && cargo clippy
cargo test --test integration_test -- --nocapture   # needs DB + running server; see tests/README.md
```
