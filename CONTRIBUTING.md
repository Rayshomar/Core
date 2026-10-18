# Contributing

Thank you for your interest in contributing to this project.

## Before You Start

- Check existing issues and pull requests before opening a new one.
- For significant changes, open an issue or discussion first.
- Do not include secrets, credentials, or private data in commits.

## Development Setup

1. Clone the repository.
2. Install the required tools and dependencies.
3. Configure the required environment variables.
4. Run the project tests before making changes.

See [README.md](README.md) for project-specific setup instructions.

## Making Changes

- Keep changes focused and related to the issue.
- Follow the existing code style and project conventions.
- Add or update tests for behavioral changes.
- Update documentation when necessary.
- Keep commits clear and descriptive.

## Pull Requests

Pull requests should include:

- A concise description of the change.
- The reason for the change.
- Testing performed and its results.
- Any configuration or migration notes.

Before submitting, verify that:

```bash
<format-command>
<lint-command>
<test-command>
```

Please do not commit generated files, local configuration, build artifacts, or credentials unless the project explicitly requires them.

## Reporting Issues

Include the following when reporting a bug:

- A clear description of the problem.
- Steps to reproduce it.
- Expected and actual behavior.
- Relevant logs or error messages.
- Environment and version information.

## CI

`.gitlab-ci.yml` runs on every MR and on `main` (not twice for an MR's branch). All jobs must pass before review.

| Job | Reproduce locally |
|---|---|
| `fmt` | `cargo fmt --all --check` |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `test` (PostgreSQL service, runs #74's migration test) | `export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db` (see [db/README.md](db/README.md)), then `cargo test --workspace` |
| `sqlx-check` | `sqlx migrate run --source db/migrations && cargo sqlx prepare --workspace --check` |
| `wasm32` | `cargo check --target wasm32-unknown-unknown -p protocol -p signing -p dkg -p encryption -p decryption` |
| `foundry` | `cd contracts && forge fmt --check && forge build && forge test` |
| `req-ids` | `python3 -m unittest discover scripts/tests && python3 scripts/req-ids.py` |

Jobs without a database run with `SQLX_OFFLINE=true`. Caches: Cargo registry (keyed on `Cargo.lock`), `target/` per job, `sqlx-cli`, Foundry's solc downloads (`svm`).

CI/CD variables the owner may set (Settings → CI/CD → Variables), none is required:

| Variable | Purpose |
|---|---|
| `CARGO_CONFIG_TOML` (type **File**) | Cargo config with the package-mirror source replacement; copied to `$CARGO_HOME/config.toml`. Unset: crates.io |
| `RUST_IMAGE` | Rust image, default `rust:1.99.0`. Its tag must equal the channel in `rust-toolchain.toml`; point it at a registry mirror if needed. rustup still downloads the toolchain's components and target (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) per job unless the image has them |
| `FOUNDRY_IMAGE` | Foundry image, default `ghcr.io/foundry-rs/foundry:v1.8.5`. `forge build` downloads `solc` on first use once there are sources; if the runner cannot reach that host, use an image with `solc` preinstalled |
| `POSTGRES_IMAGE` | PostgreSQL service image, default `postgres:17` |
| `PYTHON_IMAGE` | Image of the `req-ids` job, default `python:3.13-slim` |

## Requirement IDs

Every testable MUST / SHOULD in `docs/protocols/` and `docs/security-model.md` has an ID such as **[BS-07]** ([BA-01](docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4). Code that implements a requirement and tests that verify it cite it as `[BS-07]` in rustdoc, NatSpec, SQL comments or test doc comments; a test cites it in its doc comment (or in the file's comments, for tests under `tests/` and `*.t.sol`). Check locally from the repo root (Python 3, standard library only):

```bash
python3 -m unittest discover scripts/tests   # the checker's own tests
python3 scripts/req-ids.py [--report report.md]
```

The check (the `req-ids` job, [ADR-0064](docs/adr/0064-development-conventions-and-toolchain.md) §1) fails if a cited ID is not defined or is struck through in the docs, or if an ID of a section marked ✅ is not cited by a test. Tests disabled with `#[ignore = "pending #…"]` or `vm.skip(true)` count, and the report lists them as pending. The report (one table per document) is the job's artifact. The rules for sections and test detection are in the script's docstring.
