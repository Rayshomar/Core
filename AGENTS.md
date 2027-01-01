# AGENTS.md

Use these instructions when working in this repository.

## Project Overview

Rayshomar-Core is the open-source cryptography and blockchain core of **Rayshomar**, an online voting system. Ballots are encrypted on the voter's device with TFHE (Zama's TFHE-rs) along with a ZK proof, posted to a blockchain bulletin board, and counted homomorphically. Only the tally is decrypted, by a threshold of key holders. The proprietary **Interface** (React apps, .NET Main API) uses Core; Core never depends on the Interface.

**Status: implementation starting.** The design is documented in `docs/`. `src/` holds only a Core-API skeleton (axum server, Swagger UI, PostgreSQL pool, a `/health` endpoint). The legacy server-side-FHE prototype was removed; what is worth reusing from it is listed in `src/Design.md` §12. Contracts and WASM modules are not implemented yet (`contracts/` holds only the Foundry project skeleton and vendored `forge-std`).

Start any design or implementation task by reading `docs/overview.md`, which also holds the glossary (BBSC, SAC, PSC, DSC, SPK/SSK, DSK, EK, EvK, CRS, …). Why each decision was made is in `docs/adr/Base_Architecture.md` (sections BA-01–BA-27) and in later ADRs.

## Architecture

| Part | Dir | Role | Design doc |
|---|---|---|---|
| WASM modules | `wasm/` | Client-side crypto crates (`signing`, `dkg`, `encryption`, `decryption`) using the shared crate in `protocol/` | `wasm/Design.md` |
| Native CLI | `cli/` | Direct participation, verification, attestation and testing (BA-25). The key-holder agent runs `dkg` and `decryption` natively for authorities (BA-08) | `cli/Design.md` |
| Smart contracts | `contracts/` (Foundry) | BBSC (bulletin board per election attempt), SAC (shared ERC-4337 account), PSC (paymaster), DSC (multisig deployer/treasury) | `contracts/Design.md` |
| Core-API | `src/` (Rust, axum) | Orchestrates the election state machine, chain access via a `BulletinBoard` abstraction (EVM or DB), verifies ballots, sanitizes and tallies homomorphically, coordinates DKG and holds one key share, serves WASM | `src/Design.md` |
| Core DB | `db/` (PostgreSQL) | Staging, cache of on-chain data, Core-owned state (outbox, jobs, registrations) | `db/Design.md` |

Election states: `Ready → Starting → InProgress → Stopped → Finishing → Finished`, plus terminal `Cancelled` / `Failed` per **attempt** (a re-run is a new attempt with a fresh BBSC). See `docs/overview.md` §8.

### Hard rules (BA-02 and the BA sections cited; changing one needs a new ADR)
- **P1 No PII in Core:** only opaque external IDs from the Interface.
- **P2 Chain is the source of truth:** the DB is staging/cache and must be rebuildable from the chain.
- **P3 Core can't decrypt alone:** Core holds at most one DSK share; threshold `t ≥ 2`; never decrypt an individual ballot.
- **P4 Pinned WASM hashes** on the BBSC, taken only from a signed release manifest of reproducible builds (BA-24).
- Ballot rules are enforced by **homomorphic sanitization** (BA-04), not by decrypting.
- **Decryption only after tally attestations:** *q* ≥ 2 verifiers approved by the authorities (never Core) re-verify every ballot and attest the cipher tally on chain before any partial decryption, and never below `min_counted` counted ballots (BA-21, BA-22).
- **Key holders never run in an Interface-served page:** authorities use the native key-holder agent and register with a one-time token (BA-08).
- **Core posts its partial first; results need *q* verifier attestations; `fail()` only for missing partials** (BA-23).
- **No-chain mode is for development and tests only** (BA-10).
- **Ballot bytes always on chain** (calldata or storage); IPFS only for large public objects (BA-11).
- **Core's DSK share never enters a DB backup** (BA-07).
- **Ballot statuses are write-once** (`pending` → `verified` | `rejected` | `skipped`); authority calls carry the caller's leaf and partials are counted per party (BA-20, BA-13).
- **Every on-chain deadline exceeds the chain's forced-inclusion delay**; key holders and verifiers submit through routes they choose, never only Core's bundler; permissioned-chain elections are labelled (BA-10, BA-16).
- Key backend: build against the `insecure-dev` backend; it must never ship in release builds (BA-06).
- Untrusted TFHE data is read only with TFHE-rs **safe (size-limited, conformant) deserialization**, never raw bincode.

## Documentation map and conventions

- `docs/overview.md`: big picture, life cycle, glossary. `docs/foundations.md`: the owner's academic paper (election model, ideal properties, why each building block); **never edit its text or references**, only add approved `> [!NOTE] Current design` callouts after the text they update (BA-01). `docs/security-model.md`: trust, threats T1–T32, properties S1–S16 linked to the paper's. `docs/adr/`: decisions. `docs/adr/Base_Architecture.md` holds the design phase's decisions compacted into sections BA-01–BA-27 (former ADRs 0001–0063, mapped in its last table); later decisions are ADR files from 0064 on. How they are used: `docs/adr/README.md`; a new decision is a new ADR, never an edit of an accepted BA section or ADR. Docs cite a behavior's BA section or ADR. `docs/reviews/`: design reviews whose finding IDs (`SEC-nn`, …) the decisions cite. `docs/protocols/`: cross-cutting specs (ballot types, eligibility, ballot submission, key generation, threshold decryption, data formats, client obligations). `*/Design.md`: per-part design. `*/README.md`: build/run/test how-to. `docs/reference/tfhe-rs/`: copies of upstream TFHE-rs pages.
- Explanation lives in docs. **Reference lives in code**: utoipa → Swagger (`/docs`), rustdoc (→ wasm-bindgen `.d.ts`), Solidity NatSpec (→ `forge doc`), SQL `COMMENT ON`. Don't duplicate signatures in docs once code exists; link instead.
- Status markers describe what is merged on `main` (BA-01 point 4): ✅ Implemented (with tests citing the section's requirement IDs) · 🚧 Partly implemented · 📐 Designed, or `📐 since ADR-NNNN` when built code no longer matches · ❓ Open question; **Proposed** = not yet confirmed. Update them in the same MR as the code. Never record who is working on something in the docs; that lives in GitLab.
- **Requirement IDs** (BA-01 point 4): every testable MUST / SHOULD (and their NOT forms) in `docs/protocols/` and `docs/security-model.md` starts with a bold ID: `BT` ballot types, `BS` ballot submission, `EL` eligibility, `KG` key generation, `TD` threshold decryption, `DF` data formats, `CO` client obligations, `SM` security model (e.g. **[BS-07]**). IDs are never reused or renumbered; a removed requirement stays struck through with the ADR that removed it. Code and tests cite them as `[BS-07]` in rustdoc, NatSpec, SQL comments and test doc comments. CI enforces it (`scripts/req-ids.py`, ADR-0064 §1): a cited ID must exist and not be struck through, and every ID of a ✅ section needs a test citing it.
- **Security-critical work is test-first** (BA-01 point 4, ADR-0073): a `Conformance` task commits the conformance tests to the issue branch before the implementation tasks, disabled with `#[ignore = "pending #<issue>"]` / `vm.skip(true)`; it has no MR of its own. Later commits may only remove those markers, or add a case a review finding specifies; any other change to conformance tests needs the planner.
- **Reviews happen in the issue MR** (ADR-0073): once every task is closed, the reviewer reviews the issue MR, as its security review when the issue is security-critical. There is no review task and no per-issue report in `docs/reviews/`. Findings stay in the MR and are fixed there, never filed as separate issues or tasks.
- Notation follows the paper (overview §12.4, BA-03): voters $V_i$, candidates $C_j$, authorities $A_k$, key holders $k = 1 \dots n$ (Core-API is party $n$), attestation count *q*, cipher tally $\mathbf{c}_{\text{tally}}$. Write symbols as LaTeX `$…$`; plain text in Mermaid.
- RFC 2119 words (MUST/SHOULD/MAY) only in `docs/protocols/` and `docs/security-model.md`. Diagrams are Mermaid (the repo is on GitLab). Avoid `&` in headings that are linked to (GitLab collapses the double hyphen in anchors), and avoid `;` inside sequence-diagram messages.
- The project owner wants proposals and questions before assumptions: record unconfirmed ideas as **Proposed** / ❓, and settled decisions as ADRs (from 0064).

### When you change X, update Y
| Change | Update |
|---|---|
| A design decision (anything a BA section or ADR decided) | New ADR (next number from 0064) that amends or supersedes it, with its *Implementation impact* section; update the old one's status line and the affected docs; set markers of built parts it invalidates to `📐 since ADR-NNNN` |
| A normative statement in `docs/protocols/` or `docs/security-model.md` | Give it the next free requirement ID of that document; never renumber |
| Code that implements a requirement | Cite its ID in rustdoc / NatSpec / SQL comment and in the tests; update the section's status marker in the same MR |
| Election states or transitions | `docs/overview.md` §8 (diagram + table), `contracts/Design.md` §2.2, `src/Design.md` §5, `db/Design.md` enums |
| A ballot type | `docs/protocols/ballot-types.md` |
| Credential / Merkle leaf format | `docs/protocols/eligibility.md`, `contracts/Design.md` §3 |
| Hash domains, serialization, BlobRef | `docs/protocols/data-formats.md` |
| A WASM module function | rustdoc; `wasm/Design.md` tables until the module is ✅ |
| A contract function / event | NatSpec; `contracts/Design.md` §2.3 while 📐 |
| An endpoint | utoipa annotations (Swagger); `src/Design.md` §4 only if the group changes |
| A DB table / column | Migration with `COMMENT ON` + `db/Design.md` in the same merge request |
| New abbreviation | Glossary in `docs/overview.md` §12 |
| A new symbol | `docs/overview.md` §12.4 (with its first appearance in `docs/foundations.md`, if any) |
| Where the design departs from the paper | Propose a callout for `docs/foundations.md` and ask; never edit the paper's own text |
| A requirement on the Interface or other clients | `docs/protocols/client-obligations.md` |
| A deadline | New ADR (the schedule is BA-16); BBSC configuration in `contracts/Design.md` §2.1; `db/Design.md` §4.3 |

## Development Commands

```bash
# Core-API (skeleton) — DATABASE_URL needed at run time; also at build time once sqlx::query! is used (or offline .sqlx/)
cargo build --workspace
cargo run                     # 0.0.0.0:4591, Swagger UI at /docs, GET /health
cargo test --workspace        # needs DATABASE_URL (role with CREATEDB)
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
cargo sqlx prepare --workspace --check   # .sqlx/ up to date (after sqlx migrate run --source db/migrations)

# Database (PostgreSQL + pgAdmin), or PostgreSQL + Core-API in Docker
cd db && docker compose up -d
docker compose up --build     # repo root, after cp .env.example .env
# sqlx migrations in db/migrations/ (sqlx migrate add -r <name> --source db/migrations / sqlx migrate run --source db/migrations)

# Requirement-ID check (Python 3, standard library only)
python3 -m unittest discover scripts/tests && python3 scripts/req-ids.py

# Contracts
cd contracts && forge fmt --check && forge build && forge test

# WASM (once modules exist)
rustup target add wasm32-unknown-unknown && cargo install wasm-pack
wasm-pack build wasm/<module> --target web --dev --out-dir ../../wasm-dist/<module>
```

The repo builds against crates.io by default. A private mirror can be configured in the git-ignored `.cargo/config.toml` at the repository root or in the user's Cargo home config. CI uses `$CARGO_HOME/config.toml`. See [CONTRIBUTING.md](CONTRIBUTING.md#package-mirror).

## Key Dependencies

- **axum** (web), **tokio** (async), **sqlx** (PostgreSQL), **utoipa** + utoipa-swagger-ui (OpenAPI), **serde/serde_json**
- **tfhe** 1.8.x with `boolean`, `shortint`, `integer`, `zk-pok` (not a dependency of the current skeleton; it returns with the first crate that needs it). Commercial use needs Zama's patent license (❓ settled before launch, review FEAS-01). `zk-pok` also works for wasm32 (browser proof generation), but the TFHE-rs WASM API has **no homomorphic computation**: sanitization, tally and tally verification are native only. `set_server_key` is thread-local.
- Planned: alloy (EVM), wasm-bindgen / wasm-pack, OpenZeppelin + ERC-4337 base contracts.

## Testing

CI checks requirement IDs on every MR and selects affected suites by path (`.gitlab-ci.yml`, commands in `CONTRIBUTING.md`). Keep the path lists and `scripts/tests/ci_rules.rb` in sync with new inputs. The hour-long `ballot_tally` (`fhe-test-long`) runs by hand in an MR and automatically on `main` after a merge that touches its inputs. Every test that verifies a requirement cites its ID; security-critical requirements get conformance tests first (BA-01 point 4). Planned (see `wasm/Design.md` §10): native unit tests on module rlibs, `wasm-bindgen-test`, cross-implementation vectors (Merkle/hash/ABI between Rust and Solidity), and end-to-end runs with `rayshomar-cli` + Anvil.

## Graphify

Use Graphify in every session that investigates or changes this repository's code. Run commands from the repository root.

- Before broad source searches, run `graphify query "<task or codebase question>"`. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for a focused lookup. Verify relevant findings against the source.
- Use `graphify-out/wiki/index.md` for broad navigation when present. Open `graphify-out/GRAPH_REPORT.md` for an architecture review or when a scoped query gives insufficient context.
- After the final code edits in a task, run `graphify update .` and check its result before handing off. Run it again if you edit code afterward. This refresh uses the local AST and needs no API key.
- On a fresh checkout, use the [Graphify setup](CONTRIBUTING.md#graphify) if the CLI or `graphify-out/graph.json` is missing. If setup or a refresh fails, continue with source inspection as needed and report the specific failure at handoff.

## Local operator notes

On a configured Rayshomar workstation, the optional local handoff is at `~/.config/rayshomar/HANDOFF.md`. The repository documentation applies on every checkout.
