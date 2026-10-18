# Core-API

How to build and run Core-API. **Design:** [Design.md](Design.md). **Endpoint reference:** Swagger UI at `/docs` of a running instance.

> The code is a **skeleton**: start-up, the PostgreSQL pool, the router with Swagger UI and `GET /health`. The legacy prototype was removed; see [Design.md §12](Design.md#12-legacy-prototype-in-src).

## Requirements
- [rustup](https://rustup.rs/); the toolchain is pinned in `rust-toolchain.toml`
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
cargo test --workspace      # needs DATABASE_URL (role with CREATEDB): the migration test creates a throw-away database
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
```

## Run in Docker
The [Dockerfile](../Dockerfile) builds Core-API in a multi-stage build (`SQLX_OFFLINE=true`, `--locked`) and the image runs as a non-root user with no credentials: `DATABASE_URL` is given at run time.

```bash
docker build -t rayshomar-core .
# behind a private crates mirror: the config is a build secret and never ends up in the image
docker build --secret id=cargo_config,src=$HOME/.cargo/config.toml -t rayshomar-core .

# PostgreSQL + Core-API for local development
cp .env.example .env          # dev-only values, .env is git-ignored
docker compose up --build     # applies the migrations (RUN_MIGRATIONS=true); http://localhost:4591/health, /docs
```
`db/docker-compose.yml` remains the database-only stack with pgAdmin.
