# Handoff 02 — Implementation Roadmap: Milestones and Planning Issues

> **Start a session with:** `Read .claude/handoff/02-task-planning.md and carry it out.`
>
> **Who runs it:** the owner with an assistant session, *not* the planner bot. This session sets the roadmap; the planner bot later turns each planning issue into task issues.
>
> **Recommended model / effort:** **Opus 5.5 at `high`.** The roadmap needs a whole-design view and judgment about order, dependencies and risk, but not adversarial depth.
>
> **Written:** 2026-10-11. **Updated:** 2026-10-16 for the agent workflow (planner, developer and reviewer bots) and the requirement IDs on `main`. Never commit or create anything in GitLab without asking.

---

## 1. Mission

Turn the documented design into an **implementation roadmap**:

- **Milestones** (GitLab milestones): what exists after each one, and in which order.
- **Planning issues**: one per coherent slice of a milestone, each small enough that the planner bot can split it into **at most 10 task issues**. A planning issue says *what* and *why*; the planner decides the tasks.

**Do not implement anything and do not write task issues.** Task decomposition is the planner bot's job ([§5](#5-how-work-flows-after-this-session)).

## 2. Working agreement with the owner

- Interactive: propose, explain briefly, and let the owner decide.
- Use **AskUserQuestion with 3–4 viable options**, recommended first, and point out conflicts with BA sections or ADRs.
- Before finalizing, ask at most 4–6 questions, for example:
  - **First demo milestone:** a no-chain end-to-end election (fastest), an EVM L2 testnet, or contracts first.
  - **Parallelism:** the dispatcher runs one job at a time on the current Claude plan (`MAX_JOBS=1`); is that the planning assumption?
  - **Low-risk slices:** which planning issues may carry `Low-risk` (tasks go straight to the developer bot) and which need per-task approval.
  - **How to create the GitLab items:** by hand from the draft (default), or through the API with a token the owner provides.
- **Planning issues must not hide design decisions.** A slice that touches a ❓ item either starts with a "decide with the owner → write an ADR" step or waits, labelled as blocked in the draft.

## 3. Read first

1. [CLAUDE.md](../../CLAUDE.md): hard rules, conventions (status markers, **requirement IDs**, test-first for security-critical work), the change-propagation table, commands.
2. [docs/overview.md](../../docs/overview.md), [docs/security-model.md](../../docs/security-model.md), [docs/adr/README.md](../../docs/adr/README.md) and the [base architecture](../../docs/adr/Base_Architecture.md), especially BA-01 point 4.
3. [docs/protocols/*](../../docs/protocols/): the interfaces to implement. Every testable statement has a requirement ID.
4. [wasm/Design.md](../../wasm/Design.md), [contracts/Design.md](../../contracts/Design.md), [src/Design.md](../../src/Design.md) (§12 lists what to reuse from the removed legacy code), [db/Design.md](../../db/Design.md) (19 tables).
5. The design reviews in [docs/reviews/](../../docs/reviews/) (Handoff 01 has run; its findings are resolved in the BA sections).
6. The agent workflow the planning issues feed: `~/.config/rayshomar/claude/workflow.md` on the owner's machine (labels, turns, outcomes, task format).

## 4. Repository facts that affect the roadmap

- `src/` is a Core-API skeleton (axum, Swagger UI, sqlx pool, `GET /health`).
- `contracts/` has only Foundry's `Counter`; `lib/forge-std` is committed (not a submodule).
- `wasm/` has only `Design.md` and `README.md`; no crates yet. The target layout is root workspace + `protocol/` + `cli/` + `wasm/<module>/` ([BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)).
- `db/` has `docker-compose.yml`; there is no schema and no migrations yet.
- **Requirement IDs are on `main`** (2026-10-15): BT 13, BS 23, DF 6, EL 12, KG 18, TD 14, CO 33, SM 39. Planning issues cite the ID ranges they cover; the planner spreads them over tasks.
- **There is no CI yet.** The reviewer bot then writes "No CI: tests not independently verified". CI belongs in the first planning issue.
- `.cargo/config.toml` points crates.io to a **private Nexus mirror**. Outside that network, builds fail unless it is overridden.
- The local Rust toolchain must be at least 1.94 (`sqlx` 0.9).
- `Dockerfile` copies a stale binary name (`Rayshomar-CryptoAPI`) and hard-codes a DB URL with credentials.
- `sqlx::query!` macros need a live DB or `.sqlx` offline data at build time.
- The production key backend is **not chosen**; build on `insecure-dev` ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)).

## 5. How work flows after this session

1. The owner creates the milestones and the planning issues (label `Plan`, plus `Low-risk` where agreed), and assigns a planning issue to the planner bot when its slice should start.
2. The planner bot writes up to 10 task issues and returns the planning issue to the owner. Security-critical work becomes a `Conformance` task (tests first) plus an implementation task that depends on it.
3. The owner approves tasks by opening their MRs and assigning the developer bot; developer, reviewer and owner then iterate inside each MR.

So a planning issue is good when the planner can split it without guessing: clear goal, scope, the docs and requirement IDs involved, the criticality, and what must already be merged.

## 6. Sizing rules (for the planner's tasks, so for slicing)

- **One task = one MR = one agent session**, mostly in one part (Core-API, contracts, one WASM module, protocol crate, CLI, db), ≤ ~600–800 changed lines excluding generated files and lockfiles.
- A planning issue whose slice needs more than **10 tasks** is split into two planning issues.
- Tag **security-critical** when a bug could break a property S1–S16 (crypto, signature checks, access control, deserialization of untrusted data, key storage). Those slices cost two tasks per feature (conformance, then implementation).

| Hardness | Meaning |
|---|---|
| **1** | Mechanical: config, moves, boilerplate, docs sync |
| **2** | Standard implementation from a complete spec |
| **3** | Spec needs interpretation, or there's cross-component integration |
| **4** | Security-critical or subtle protocol/crypto/EVM-validation logic |
| **5** | Research-grade: no off-the-shelf solution, needs evaluation or new cryptography |

## 7. Model and effort rubric

The planner and reviewer bots always run Opus at high effort. The developer bot runs **Sonnet at high effort** by default; `Security-critical` tasks get Opus automatically, and the planner adds `model:opus` (hardness 3 and up) or `effort:medium` (docs-only, mechanical) to individual tasks. Put the expected mix in each planning issue so the planner labels the tasks accordingly. The rubric below is the guide; Haiku is not used by default.

| Task profile | Model · effort | Examples |
|---|---|---|
| Hardness 1, fully specified, low risk | **Haiku 5.5 · low–medium** | Fix the Dockerfile binary name, `.gitignore`/CI config tweaks, remove the `Counter` boilerplate, doc status-marker sync |
| Hardness 2, clear spec, not security-critical | **Sonnet 5.5 · medium** | sqlx migrations from db/Design.md tables, axum CRUD endpoints with utoipa, outbox/indexer plumbing, CLI argument handling |
| Hardness 3, or hardness 2 but security-critical | **Sonnet 5.5 · high**, or **Opus 5.5 · medium** | Election state machine with guards, Merkle tree with OpenZeppelin cross-implementation vectors, BBSC phase logic and events, wasm-bindgen glue with safe serialization |
| Hardness 4 | **Opus 5.5 · high** | SAC `validateUserOp` (Merkle, P-256/WebAuthn/k1, calldata–leaf binding, 2D nonces), PSC accounting, homomorphic validity predicates and sanitization, ZK metadata binding, DSK share sealing/backup, attestation gating |
| Hardness 5, or security reviews of hardness-4 code | **Opus 5.5 · xhigh–max** | Production threshold-backend evaluation, CRS ceremony, browser feasibility benchmarks, pre-merge security review of contracts and crypto |

- Security-critical slices end with a **review task** by a fresh session (Opus 5.5, high or xhigh), on top of the reviewer bot.
- No reliable comparison with Fable 5.1 is available, so it is not in the rubric.

## 8. Milestone skeleton (refine, don't copy blindly)

| Milestone | Goal | Example slices |
|---|---|---|
| **M0 Foundations** | The repo builds anywhere and CI runs | CI first (fmt, clippy, test, forge, plus a requirement-ID coverage check, **Proposed** in BA-01 point 4); Cargo workspace per [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout); Nexus mirror override; fix the Dockerfile; sqlx migrations scaffold + offline `.sqlx`; remove `Counter` |
| **M1 Protocol crate** | Shared definitions every part agrees on | Domain-tagged keccak hashing + `BlobRef` (DF); OpenZeppelin-compatible Merkle tree + cross-implementation vectors (EL); ballot-type framework + `single_choice` + `multi_choice` (BT); safe-serialization wrappers with size and conformance limits (DF); TFHE parameter set |
| **M2 Contracts** | BBSC/SAC/PSC/DSC per contracts/Design.md | BBSC config + phases; ballots + re-voting + rejection rule (BS); tally, attestations and decryption (TD); SAC validation (k1, then P-256 raw, then WebAuthn); PSC budgets; DSC Safe module; deploy scripts; gas snapshots |
| **M3 Core-API skeleton** | Elections run end to end in no-chain mode | Config + secret-backend trait; auth (Bearer, API keys, registration tokens); migrations for all 19 tables; election/attempt state machine; registry + PoP verification; eligibility tree builder; `DbBoard`; audit trail |
| **M4 Crypto in Core** | Real ballots verified and tallied | `insecure-dev` key backend behind a feature; proof verification pipeline; sanitization + widened tally per ballot type; partial decrypt / verify / combine (KG, TD); `verify-tally` logic in the protocol crate |
| **M5 WASM modules** | Browser participation | signing (local, then WebAuthn); encryption with proof; dkg + decryption with dev backend; share backup export/import; build pipeline, SHA-256 digests, serving (CO) |
| **M6 CLI and end to end** | Direct participation and audits | keygen/register/vote; dkg/decrypt; verify / verify-tally / attest-tally; e2e scripts: no-chain and Anvil |
| **M7 EVM integration** | Full flow on a chain | `EvmBoard` (alloy bindings, outbox, indexer with confirmations and reorgs); bundler endpoint forwarding to NaaS; IPFS upload + pinner; fee estimation (needs a decision) |
| **M8 Hardening** | Evidence for open decisions | Benchmarks (browser keygen, proof time on low-end phones, sanitization cost, gas per strategy); production-backend evaluation (Zama KMS license) → ADR; security review of M2/M4/M5 |

Mark slices blocked on open decisions, for example: fee formula, attestation submission path and deadline, production key backend, SAC batch size, Solidity/EntryPoint versions.

## 9. Planning issue template

```markdown
Title: <milestone>: <slice in imperative form>
Labels: Plan [, Low-risk] [, Security-critical] · Milestone: <M?>

## Goal
What exists after this slice that didn't before, in a few sentences.

## Scope
- In: parts, features, and the requirement ID ranges covered (e.g. BS-01–BS-09)
- Out: what a later planning issue covers

## Read first
Doc sections, BA sections or ADRs, protocol docs.

## Criticality
security-critical (conformance tasks first) | normal. Low-risk: yes/no, and why.

## Depends on
Planning issues or milestones that must be merged first, or "none".

## Notes for the planner
Expected number of tasks (≤ 10), recommended model · effort per kind of task, known pitfalls, legacy code to reuse (src/Design.md §12), open questions that must stay out of scope.
```

## 10. Deliverables of this session

1. **`.claude/handoff/02-roadmap-draft.md`** (not committed unless the owner asks):
   - the milestones with goals, order and a Mermaid dependency graph;
   - every planning issue, filled in from the template above, in the order they should start;
   - a critical-path note and the slices blocked on decisions.
2. **After the owner approves**, the GitLab items, created the way the owner chose in §2.
3. A short closing summary: planning issues per milestone, which slices are security-critical or Low-risk, which are blocked on decisions, and the first planning issue to assign to the planner (normally M0 CI).

Check every link in the new files and render the Mermaid graphs before finishing.
