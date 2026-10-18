# Core-API

How to build and run Core-API. **Design:** [Design.md](Design.md). **Endpoint reference:** Swagger UI at `/docs` of a running instance.

> The code is a **skeleton**: start-up, the PostgreSQL pool, the router with Swagger UI and `GET /health`. The legacy prototype was removed; see [Design.md §12](Design.md#12-legacy-prototype-in-src).

## Requirements
- Rust toolchain supporting edition 2024
- A running PostgreSQL: see [db/README.md](../db/README.md) (no schema is needed yet)

## Configuration
| Variable | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | yes | e.g. `postgresql://parsa:parsa@127.0.0.1:5432/crypto_db`; may be put in a `.env` file (loaded with `dotenvy`) |
| `RUN_MIGRATIONS` | no | `true` applies the pending sqlx migrations of `db/migrations/` at start-up and logs how many ran; default `false` (run them with `sqlx migrate run` instead, see [db/README.md](../db/README.md#2-schema)) |

The listen address is currently fixed to `0.0.0.0:4591`. The target configuration is listed in [Design.md §10](Design.md#10-configuration-proposed).

## Build, run, test
```bash
cargo build                 # once sqlx::query! is used, it needs DATABASE_URL or SQLX_OFFLINE=true (committed .sqlx/ data) at build time
cargo run                   # → http://localhost:4591/docs, http://localhost:4591/health
cargo test                  # needs DATABASE_URL (role with CREATEDB): the migration test creates a throw-away database
cargo fmt && cargo clippy
```
