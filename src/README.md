# Core-API

How to build and run Core-API. **Design:** [Design.md](Design.md). **Endpoint reference:** Swagger UI at `/docs` of a running instance.

> Core-API is **partly built**: start-up, the PostgreSQL pool, typed configuration, the `/v1` router with `GET /v1/health` and `GET /v1/ready`, Swagger UI, JSON errors, request logs, Main API Bearer authentication and the `dev` secret backend. Status: [Design.md](Design.md). The legacy prototype was removed; see [Design.md §12](Design.md#12-legacy-prototype-in-src).

## Requirements
- [rustup](https://rustup.rs/); the toolchain is pinned in `rust-toolchain.toml`
- A running PostgreSQL: see [db/README.md](../db/README.md) (no schema is needed yet)

## Configuration
| Variable | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | yes | e.g. `postgresql://parsa:parsa@127.0.0.1:5432/crypto_db`; may be put in a `.env` file (loaded with `dotenvy`) |
| `RUN_MIGRATIONS` | no | `true` applies the pending sqlx migrations of `db/migrations/` at start-up and logs how many ran; `false` (default) does not (run them with `sqlx migrate run` instead, see [db/README.md](../db/README.md#2-schema)) |
| `BIND_ADDR` | no | Listen address; default `0.0.0.0:4591` |
| `CORE_INSTANCE_ID` | yes | `bytes32` ID of this deployment: `0x` and 64 lowercase hex digits ([data formats §5](../docs/protocols/data-formats.md#5-api-and-identifier-conventions)) |
| `BACKUP_RETENTION_DAYS` | yes | 0 to 30 ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)) |
| `MAIN_API_TOKENS` | one of the two | Accepted Main API Bearer tokens, comma-separated `label:token` (rules: [Design.md §8](Design.md#8-keys-and-secrets), rustdoc of `auth::main_api`) |
| `MAIN_API_TOKENS_FILE` | one of the two | File with one `label:token` per line; `kill -HUP <pid>` reloads it; a failed reload keeps the current tokens |
| `DKG_BACKEND` | no | Set to `insecure-dev/v1` to run no-chain ceremonies in a native build with the `insecure-dev` feature |
| `DKG_IPFS_RPC` | with DKG | HTTP(S) origin of a trusted Kubo RPC server, for example `http://127.0.0.1:5001` |
| `SECRET_BACKEND` | yes | `dev` (keys in variables or files, development only) until Vault/KMS adapters exist |
| `OPERATOR_KEY_REF` | no (default: none) | `env:<VAR>` or `file:<path>` of the operator key (`0x` and 64 lowercase hex digits) |
| `KEK_REF` | no (default: none) | `env:<VAR>` or `file:<path>` of the KEK of Core's share; same format |
| `SCHEDULER_TICK_SECS` | no | Seconds between two scheduler ticks, 1 to 3600; default 5. The scheduler runs only with an operator key |
| `RUST_LOG` | no | `tracing` filter; default `info` |
| `LOG_FORMAT` | no | `json` (default) or `pretty` |

All variables are checked at start-up and every problem is reported together; no value is echoed. The configured secrets are loaded once at start-up (an invalid one stops it) and `/v1/ready` checks each. Logs carry a request ID (the `x-request-id` response header) and the matched route, never the URI, query string, headers or client IP. The full configuration, built and planned, is in [Design.md §10](Design.md#10-configuration).

### Local DKG

Build with `cargo run --features insecure-dev` and set both DKG variables, `OPERATOR_KEY_REF` and `KEK_REF`. Install `curl` and use a Kubo RPC endpoint on a trusted network. Core uses `add` for uploads and `cat` for bounded downloads. HTTP and scheduled starts use the same coordinator and record `insecure-dev/v1` in the signed configuration. This backend is for development and tests only.

To publish a cipher tally, run Core-API in a Linux VM configured with the **x86-64-v2-AES** CPU model. Core checks the CPU flags and recomputes a pinned reference vector before publication. See [Ballot Types §1.6](../docs/protocols/ballot-types.md#16-tally-platforms).

The native integration test runs two authorities in process. Run it with the PostgreSQL test environment.

```sh
cargo test -p rayshomar-core --features insecure-dev --test scheduler native_ceremony_requires_a_durable_share_and_checked_public_outputs
```

## Build, run, test
```bash
cargo build                 # once sqlx::query! is used, it needs DATABASE_URL or SQLX_OFFLINE=true (committed .sqlx/ data) at build time
cargo run                   # → http://localhost:4591/docs, /v1/health, /v1/ready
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
docker compose up --build     # applies the migrations (RUN_MIGRATIONS=true); http://localhost:4591/v1/health, /docs
```
`db/docker-compose.yml` remains the database-only stack with pgAdmin.
