# Contributing

Thank you for your interest in contributing to this project.

## Before You Start

- Check existing issues and merge requests before opening a new one.
- For significant changes, open an issue or discussion first. Design changes start with an [ADR](docs/adr/README.md), never an edit of an accepted decision.
- Never commit secrets, credentials or private data. Core holds no personal data at all: only opaque external IDs (hard rule P1, see [CLAUDE.md](CLAUDE.md)).

## Development Setup

1. Install [rustup](https://rustup.rs/), Docker, [Foundry](https://book.getfoundry.sh/) and Python 3. On the first `cargo` call, rustup ensures the pinned toolchain has Rustfmt, Clippy and the `wasm32-unknown-unknown` target, as requested in `rust-toolchain.toml`.
2. Start the database and point the tests at it ([db/README.md](db/README.md)):
   ```bash
   (cd db && docker compose up -d)
   export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db
   ```
3. For the `sqlx-check` job install `sqlx-cli` ([db/README.md](db/README.md#2-schema)).
4. Build and test: `cargo build --workspace && cargo test --workspace`.

### Package mirror

The repository builds against crates.io by default. To use a private registry mirror for this checkout, put the source replacement in the ignored `.cargo/config.toml` at the repository root. To use it across projects, put it in your Cargo home config (`~/.cargo/config.toml` by default):

```toml
[source.crates-io]
replace-with = "mirror"

[source.mirror]
registry = "sparse+https://nexus.example.com/repository/crates-proxy/"
```

CI can supply its own Cargo config through the `CARGO_CONFIG_TOML` variable (see [CI](#ci)). The local config is excluded from the Docker build context. For Docker builds that use a mirror, pass the config explicitly as the [`cargo_config` build secret](src/README.md#run-in-docker).

### Graphify

Install the [Graphify CLI](https://github.com/Graphify-Labs/graphify) with `uv tool install graphifyy` or `pipx install graphifyy`. From the repository root, run `graphify extract . --code-only --no-viz` if `graphify-out/graph.json` is missing. This creates a local code graph without an API key. The generated `graphify-out/` directory is Git-ignored.

The repository supplies the `$graphify` skill for Codex. Use `graphify query "<question>"` before broad source searches and `graphify update .` after the final code edits, as described in [AGENTS.md](AGENTS.md#graphify).

## Making Changes

- Keep changes focused and related to the issue. Commit messages follow `#<issue> <Type>(<scope>): <summary>` (see `git log`).
- Follow the existing code style and the conventions and the "When you change X, update Y" table in [AGENTS.md](AGENTS.md): cite requirement IDs, update status markers and docs in the same MR.
- Add or update tests for behavioral changes. Security-critical work is test-first: conformance tests are committed to the issue branch before the implementation, disabled with `#[ignore = "pending #<issue>"]` / `vm.skip(true)` ([ADR-0073](docs/adr/0073-conformance-tests-on-the-issue-branch-and-reviews-in-the-issue-mr.md)).
- Review findings are fixed in the same MR; they are not filed as separate issues.
- Do not commit generated files, local configuration, build artifacts or credentials.

## Merge Requests

An MR includes a concise description, the reason, the exact test commands you ran and their results, and any configuration or migration notes. Before submitting, run what CI runs (details in [CI](#ci)):

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p protocol --all-targets --features server,test-keys -- -D warnings
cargo test --workspace
cargo test -p protocol --release --features server,test-keys
cargo deny --workspace --all-features check bans
sqlx migrate run --source db/migrations && cargo sqlx prepare --workspace --check
cargo check --target wasm32-unknown-unknown -p protocol -p signing -p dkg -p encryption -p decryption
(cd contracts && forge fmt --check && forge build && forge test)
python3 -m unittest discover scripts/tests && python3 scripts/req-ids.py
```

The FHE-heavy tests of `protocol` (keys, proofs, expansion) are outside `cargo test --workspace`, in the `fhe-test` job, except `ballot_tally` (the homomorphic side of `single_choice/v1` and the canonical tally), which takes about an hour and is in `fhe-test-long` (see [CI](#ci)); run them all when you change `protocol::fhe` or `protocol::ballot`: `cargo test -p protocol --release --features server,test-keys`. Dependencies are optimised in dev and test builds too (`[profile.dev.package."*"]` in `Cargo.toml`), because unoptimised TFHE-rs takes minutes for one CRS.

Run the native threshold-key conformance suite with `cargo test -p decryption --release --features insecure-dev --test threshold_conformance`, as in the `fhe-test` job. The optimized profile runs key generation in the opt-in development backend. `cargo test -p dkg --test envelope_conformance` checks share storage, and the workspace tests also check the release gate.

Release artifacts use the default feature graph. Check it with `scripts/release-features.sh`. To check a candidate release feature selection, pass `--features` to the script. For example, `scripts/release-features.sh --features rayshomar-core/insecure-dev` must fail because Core-API forwards the feature to the native DKG backend ([KG-14], BA-06).

## Reporting Issues

Include the following when reporting a bug:

- A clear description of the problem.
- Steps to reproduce it.
- Expected and actual behavior.
- Relevant logs or error messages.
- Environment and version information.

## CI

`.gitlab-ci.yml` runs on every MR, on `main`, and on pushes to a branch that has no open MR yet (not twice for an MR's branch). All automatic jobs must pass before review. Every pipeline checks requirement IDs. The [job rules](.gitlab-ci.yml) select other checks from the MR diff, the push to `main`, or the full branch diff against the default branch before an MR exists. Skipped checks remain available manually. New commits cancel superseded checks on the same branch or MR. Default-branch pipelines and running research matrices are preserved.

- Documentation alone runs `req-ids`. Solidity and Foundry changes also run `foundry`.
- Workspace Rust changes run formatting, lint and native tests. Protocol and WASM builds also check the browser target. Optimized tests cover the protocol, key and encryption modules, Core integration paths, migrations and shared fixtures.
- Cargo manifests, the lockfile, dependency patches and the toolchain select broader checks including dependency bans and release features. SQLx checks cover migrations, query metadata and database-related sources.
- Shared test vectors select their Rust and Solidity consumers. Changes to the pipeline, resource script or Rust image recipe run all standard checks and the tally platform check.

When adding an input, update the relevant path lists and run `ruby scripts/tests/ci_rules.rb` from the repository root to check representative paths using Ruby's standard library.

| Job | Reproduce locally |
|---|---|
| `fmt` | `cargo fmt --all --check` |
| `clippy` (with [clippy.toml](clippy.toml): `tfhe::safe_serialization` only in `protocol::fhe`) | `cargo clippy --workspace --all-targets -- -D warnings`, then `cargo clippy -p protocol --all-targets --features server,test-keys -- -D warnings` |
| `test` (PostgreSQL service, runs #74's migration test) | `export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db` (see [db/README.md](db/README.md)), then `RUST_TEST_THREADS=4 cargo test --workspace` |
| `fhe-test` | `cargo test -p protocol --release --features server,test-keys --lib --test <each file of protocol/tests but ballot_tally>`, then `--doc`. Run the threshold-key command above, then the two optimized Core DKG commands in [the job](.gitlab-ci.yml). |
| `fhe-test-long` (about an hour, on the runner tagged `long-run`; see below) | `cargo test -p protocol --release --features server,test-keys --test ballot_tally` |
| `deny` (raw `bincode` banned from workspace code, [DF-04], [deny.toml](deny.toml)) | `cargo install cargo-deny --version '^0.20' --locked --no-default-features`, then `cargo deny --workspace --all-features check bans` |
| `release-features` (no release build enables `protocol/test-keys` or an `insecure-dev` backend, P3, BA-06) | `scripts/release-features.sh` |
| `sqlx-check` | `sqlx migrate run --source db/migrations && cargo sqlx prepare --workspace --check` |
| `wasm32` | `cargo check --target wasm32-unknown-unknown -p protocol -p signing -p dkg -p encryption -p decryption` then `sh scripts/wasm-ci.sh` in the Linux CI image ([local commands](wasm/README.md)) |
| `foundry` | `cd contracts && forge fmt --check && forge build && forge test` |
| `req-ids` | `python3 -m unittest discover scripts/tests && python3 scripts/req-ids.py` |
| `no-chain-e2e` | `sh scripts/no-chain/demo.sh` on the [Demo 1 platform](cli/README.md#run-demo-1) |

For Demo 1, create a GitLab pipeline schedule targeting `main` (for example, weekly at 02:00 UTC). Default-branch schedules run `no-chain-e2e` and `req-ids`. They skip automatic diff-based jobs because schedules have no push diff. Changes under `scripts/no-chain/` or to `.env.example` also run the demo. Other MRs can start it manually.

A job that takes an hour or more (today `fhe-test-long`) starts on its own only on `main`, after a merge that changed the code it tests (`protocol`'s ballot, encoding or FHE code, tally vectors, the manifests, `Cargo.lock`, `rust-toolchain.toml`, `vendor/` or `.gitlab-ci.yml`), so MR and branch pipelines stay short. In an MR it is a manual job that does not block the pipeline: start it (the job's ▶ button) when the MR changes that code, at the latest before the merge.

`tally-determinism` (research, #21) is not in the default pipeline: start it by hand, or run a pipeline with the variable `TALLY_DETERMINISM=1`. It runs [the harness's quick matrix](research/tally-determinism/README.md#runbook) with the FFT plan pinned, plus the scalar-SIMD build, on the runner's CPU (one to two hours) and keeps the result JSONs as artifacts. Only the runner tagged `long-run` takes it, as it takes `fhe-test-long`, so neither holds one of the default runner's job slots for hours.

`tally-platform` is the platform check of the canonical tally `tally/v1` ([ADR-0071](docs/adr/0071-canonical-tally-computation.md) point 9, [ballot types §1.6](docs/protocols/ballot-types.md#16-tally-platforms)). It recomputes the reference digests of [`test-vectors/tally-v1.json`](test-vectors/tally-v1.json) on the default runner, a VM with the x86-64-v2-AES CPU model (the job checks the CPU flags) and fails on any difference: `cargo test -p protocol --release --features server,test-keys --test ballot_tally tally_v1_stages_match_the_reference_digests`. It is FHE-heavy, so it runs only when `Cargo.lock`, `rust-toolchain.toml`, `vendor/` (the patched pulp, [vendor/README.md](vendor/README.md)), the tally's code in `protocol` or the vectors change, and by hand; run it by hand before each release. On a difference the test prints the digests it computed in the file's layout. The digests in the file come only from this job's log, never from a developer machine; a new TFHE-rs version or parameter set is a new computation version, not a refresh of the digests.

Jobs without a database run with `SQLX_OFFLINE=true`. Debug builds carry line tables only (`CARGO_PROFILE_DEV_DEBUG=line-tables-only`). Caches: Cargo registry (keyed on `Cargo.lock`), `target/` per job (keyed on `rust-toolchain.toml` only, so each job has one entry that every run overwrites; the job ends with `cargo clean --workspace`, so it keeps dependencies only), `sqlx-cli`, `cargo-deny`. A change to a variable that rebuilds every artifact (a `CARGO_PROFILE_*`, `RUSTFLAGS`) bumps the `-vN` of the `target/` cache keys, so the old artifacts are not carried along. Builds of replaced dependency versions stay in a `target/` entry until the toolchain or the `-vN` changes; bump the `-vN` when the entries have grown large. On failure or cancellation, `after_script` removes unpacked Rust build output. Successful caches remain available. Runner loss or a hard timeout can prevent cleanup. The runner host deletes cache entries that no job has read for 7 days, and the least recently read ones when its disk passes 80%.

Every job logs `CI resources: cpu_time_seconds=… peak_memory_mib=…` after its script, including on failure. These are cgroup counters for the job container: CPU time summed over its processes and peak memory including page cache. PostgreSQL and other service containers are separate and are not included. If the runner does not expose cgroup counters, the log says `unavailable`. Compare these measurements across several pipelines before changing job concurrency or test coverage.

[The optional Rust image](scripts/ci.Dockerfile) includes rustfmt, Clippy, the WASM target, cargo-deny and SQLx CLI. Build it on each runner host with the pinned Rust version. For a private mirror, pass `--secret id=cargo_config,src=.cargo/config.toml`. For a base with the pinned rustup components preinstalled, pass `--build-arg BASE=<prepared-image>`.

```bash
docker build -f scripts/ci.Dockerfile -t core-ci-rust:1.99.0 .
docker run --rm --network none core-ci-rust:1.99.0 sh -ec 'cargo fmt --version && cargo clippy --version && rustup target list --installed | grep -x wasm32-unknown-unknown && cargo deny --version && cargo sqlx --version && sqlx --version'
```

Set `RUST_IMAGE` to the resulting image for all branches. With pull policy `never`, preload it on each Docker host before switching. Plain Rust images fall back to installing the pinned tools in cached directories.

CI/CD variables the owner may set (Settings → CI/CD → Variables), none is required:

| Variable | Purpose |
|---|---|
| `CARGO_CONFIG_TOML` (type **File**) | Cargo config with the package-mirror source replacement; copied to `$CARGO_HOME/config.toml`. Unset: crates.io |
| `RUST_IMAGE` | Rust image, default `rust:1.99.0`. Its tag must equal the channel in `rust-toolchain.toml`; point it at a registry mirror if needed. rustup still downloads the toolchain's components and target (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) per job unless the image has them |
| `FOUNDRY_IMAGE` | Foundry image, default `ghcr.io/foundry-rs/foundry:v1.8.5`. `forge build` downloads the `solc` of `contracts/foundry.toml` from binaries.soliditylang.org into `~/.svm`, outside the project dir, so no cache keeps it. If the runner cannot reach that host, build an image with it from [`contracts/ci.Dockerfile`](contracts/ci.Dockerfile) and point this variable at it; rebuild it when this default or `solc_version` changes |
| `POSTGRES_IMAGE` | PostgreSQL service image, default `postgres:17` |
| `PYTHON_IMAGE` | Image of the `req-ids` job, default `python:3.13-slim` |

## Requirement IDs

Every testable MUST / SHOULD in `docs/protocols/` and `docs/security-model.md` has an ID such as **[BS-07]** ([BA-01](docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4). Code that implements a requirement and tests that verify it cite it as `[BS-07]` in rustdoc, NatSpec, SQL comments or test doc comments; a test cites it in its doc comment (or in the file's comments, for tests under `tests/` and `*.t.sol`). Check locally from the repo root (Python 3, standard library only):

```bash
python3 -m unittest discover scripts/tests   # the checker's own tests
python3 scripts/req-ids.py [--report report.md]
```

The check (the `req-ids` job, [ADR-0064](docs/adr/0064-development-conventions-and-toolchain.md) §1) fails if a cited ID is not defined or is struck through in the docs, or if an ID of a section marked ✅ is not cited by a test. Tests disabled with `#[ignore = "pending #…"]` or `vm.skip(true)` count, and the report lists them as pending. The report (one table per document) is the job's artifact. The rules for sections and test detection are in the script's docstring.
