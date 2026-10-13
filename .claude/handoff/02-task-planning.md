# Handoff 02 — Implementation Planning: Agent-Sized Tasks

> **Start a session with:** `Read .claude/handoff/02-task-planning.md and carry it out.`
>
> **Recommended model / effort:** **Opus 5.5 at `high`.** Planning needs a whole-design view and judgment about decomposition, dependencies and risk. It doesn't need the adversarial depth of the security review, so `xhigh` is not necessary. Use `xhigh` only if the security review changed many ADRs and the plan must reconcile them.
>
> **Run this after Handoff 01** ([01-security-ux-review.md](01-security-ux-review.md)): that review may change ADRs, and therefore tasks. If you run this first, tag every task that touches an area listed in Handoff 01 §5 as `review-sensitive`.
>
> **Written:** 2026-10-11. Branch `8-api-redesign`. The docs may be uncommitted: check `git status` and never commit without asking.

---

## 1. Mission

Turn the documented design into an **implementation roadmap of tasks that individual future agent sessions can complete**. Each task gets:
- a feasible size and a hardness rating;
- dependencies;
- concrete acceptance criteria;
- the docs and ADRs to read;
- a **recommended model and effort** with a one-line justification.

**Do not implement anything** in this session. The deliverable is the plan.

## 2. Working agreement with the user

- Interactive: propose, explain briefly (the user is new to formal planning and documentation practice), and let them decide.
- Use **AskUserQuestion with 3–4 viable options**, recommended first, and point out conflicts with existing ADRs.
- Before finalizing, ask at most 4–6 questions, for example:
  - **Output location:** task files only, or also GitLab issues through `glab`? The repo uses GitLab with issue-numbered branches like `8-api-redesign`.
  - **First demo milestone:** a no-chain end-to-end election (fastest), an EVM L2 testnet, or contracts first.
  - **Parallelism:** how many agents or people work at once.
  - **CI:** GitLab CI from the start, or later.
- **Tasks must not hide design decisions.** If a task touches a ❓ item, it either includes a "decide with the user → write an ADR" step or is marked `blocked-on-decision`.
- Don't commit or create issues without asking.

## 3. Read first

1. [CLAUDE.md](../../CLAUDE.md): hard rules, the change-propagation table, commands.
2. [docs/overview.md](../../docs/overview.md), [docs/security-model.md](../../docs/security-model.md), [docs/adr/README.md](../../docs/adr/README.md) (all ADRs).
3. [docs/protocols/*](../../docs/protocols/): these define the interfaces tasks must implement.
4. [wasm/Design.md](../../wasm/Design.md), [contracts/Design.md](../../contracts/Design.md), [src/Design.md](../../src/Design.md) (§12 lists the legacy code to reuse), [db/Design.md](../../db/Design.md) (19 tables).
5. The security review report, if Handoff 01 has run (`docs/reviews/` or `.claude/reviews/`).
6. The legacy code, only to judge reuse: `src/routes.rs`, `src/crypto.rs`, `src/handlers/vote.rs`, `src/handlers/computation.rs`. Use `graphify query` first, as CLAUDE.md requires.

## 4. Repository facts that affect tasks

- `src/` is a legacy axum/sqlx/tfhe 1.8 prototype (server-held key). The target design replaces it; reuse is listed in src/Design.md §12.
- `contracts/` has only Foundry's `Counter`; `lib/forge-std` is committed (not a submodule).
- `wasm/` has only `Design.md` and `README.md`; no crates yet. The target layout is root workspace + `protocol/` + `cli/` + `wasm/<module>/` ([BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)).
- `db/` has `docker-compose.yml` and a legacy `init.sql`; there are no migrations yet.
- `.cargo/config.toml` points crates.io to a **private Nexus mirror**. Outside that network, builds fail unless it is overridden.
- `Dockerfile` copies a stale binary name (`Rayshomar-CryptoAPI`) and hard-codes a DB URL with credentials.
- `tests/` is the legacy integration test (old `devDB/` path).
- `sqlx::query!` macros need a live DB or `.sqlx` offline data at build time.
- The production key backend is **not chosen**; build on `insecure-dev` ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)).

## 5. Task sizing rules

- **One task = one merge request = one agent session.** It mostly touches one part (Core-API, contracts, one WASM module, protocol crate, CLI, db).
- Target **≤ ~600–800 changed lines**, excluding generated files and lockfiles. Larger work is split.
- Every task has **acceptance criteria the agent can run itself**, e.g. `cargo test -p protocol`, `forge test --match-contract BBSC`, `wasm-pack test --headless --chrome`, a named e2e script.
- Every task lists the **docs and ADR sections it implements**, and which docs it must update (CLAUDE.md table), including the status markers 📐 → ✅.
- Dependencies are explicit; mark tasks that can run in parallel.
- Tag `security-critical` when a bug could break a property S1–S11 (crypto, signature checks, access control, deserialization of untrusted data, key storage).

| Size | Meaning |
|---|---|
| **S** | ≤ ~200 lines, single concern, a few hours for a human |
| **M** | ~200–600 lines, one component, about a day |
| **L** | ~600–800 lines or tricky integration; split if possible |

| Hardness | Meaning |
|---|---|
| **1** | Mechanical: config, moves, boilerplate, docs sync |
| **2** | Standard implementation from a complete spec |
| **3** | Spec needs interpretation, or there's cross-component integration |
| **4** | Security-critical or subtle protocol/crypto/EVM-validation logic |
| **5** | Research-grade: no off-the-shelf solution, needs evaluation or new cryptography |

## 6. Model and effort rubric

Assign each task a model and effort, with a one-line reason. Starting rubric (refine it with the user if they want):

| Task profile | Model · effort | Examples |
|---|---|---|
| Hardness 1, fully specified, low risk | **Haiku 5.5 · low–medium** | Fix the Dockerfile binary name, `.gitignore`/CI config tweaks, remove the `Counter` boilerplate, doc status-marker sync |
| Hardness 2, clear spec, not security-critical | **Sonnet 5.5 · medium** | sqlx migrations from db/Design.md tables, axum CRUD endpoints with utoipa, outbox/indexer plumbing, CLI argument handling, README/how-to updates |
| Hardness 3, or hardness 2 but security-critical | **Sonnet 5.5 · high**, or **Opus 5.5 · medium** | Election state machine with guards, Merkle tree with OpenZeppelin cross-implementation vectors, BBSC phase logic and events, wasm-bindgen glue with safe serialization |
| Hardness 4 | **Opus 5.5 · high** | SAC `validateUserOp` (Merkle, P-256/WebAuthn/k1, calldata–leaf binding, 2D nonces), PSC accounting, homomorphic validity predicates and sanitization, ZK metadata binding, DSK share sealing/backup, attestation gating |
| Hardness 5, or security reviews of hardness-4 code | **Opus 5.5 · xhigh–max** | Production threshold-backend evaluation and integration, CRS ceremony, browser feasibility benchmarks and their interpretation, pre-merge security review of contracts and crypto |

Guidance:
- Pair every `security-critical` implementation task with a follow-up **review task** (Opus 5.5, high or xhigh) by a fresh session.
- If a task fails its acceptance criteria twice, the next attempt moves up one effort level (or one model tier).
- I have no reliable information on how Fable 5.1 compares with these models, so it is not in the rubric. If the user's plan positions it as the most capable model, consider it for hardness-5 tasks.

## 7. Milestone skeleton (refine, don't copy blindly)

| Milestone | Goal | Example tasks |
|---|---|---|
| **M0 Foundations** | The repo builds anywhere and CI runs | Cargo workspace per [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout) (root `src/` + `protocol/` + `cli/` + `wasm/*` stubs); Nexus mirror override strategy; CI (fmt, clippy, test, forge); fix the Dockerfile; sqlx migrations scaffold + offline `.sqlx`; remove `Counter` |
| **M1 Protocol crate** | Shared definitions every part agrees on | Domain-tagged keccak hashing + `BlobRef`; OpenZeppelin-compatible Merkle tree + cross-implementation vectors; ballot-type framework + `single_choice` + `multi_choice` (encode, validate, predicate spec); safe-serialization wrappers with size and conformance limits; TFHE parameter set |
| **M2 Contracts** | BBSC/SAC/PSC/DSC per contracts/Design.md | BBSC config + phases; BBSC ballots + re-voting + rejection rule; BBSC tally, attestations and decryption; SAC validation (split: k1, then P-256 raw, then WebAuthn); PSC budgets; DSC Safe module; deploy scripts; gas snapshots |
| **M3 Core-API skeleton** | Elections run end to end in no-chain mode | Config + secret-backend trait; auth (Bearer, API keys, registration tokens); migrations for all 19 tables; election/attempt state machine; registry + PoP verification; eligibility tree builder; `DbBoard`; audit trail |
| **M4 Crypto in Core** | Real ballots verified and tallied | `insecure-dev` key backend behind a feature; proof verification pipeline; sanitization + widened tally per ballot type; partial decrypt / verify / combine (dev backend); `verify-tally` logic in the protocol crate |
| **M5 WASM modules** | Browser participation | signing (local, then WebAuthn); encryption with proof; dkg + decryption with dev backend; share backup export/import; build pipeline, SHA-256 digests, serving |
| **M6 CLI and end to end** | Direct participation and audits | keygen/register/vote; dkg/decrypt; verify / verify-tally / attest-tally; e2e scripts: no-chain and Anvil |
| **M7 EVM integration** | Full flow on a chain | `EvmBoard` (alloy bindings, outbox, indexer with confirmations and reorgs); bundler endpoint forwarding to NaaS; IPFS upload + pinner; fee estimation (needs a decision) |
| **M8 Hardening** | Evidence for open decisions | Benchmarks (browser keygen, proof time on low-end phones, sanitization cost, gas per strategy); production-backend evaluation (Zama KMS license) → ADR; security review of M2/M4/M5 |

Mark tasks blocked on open decisions, for example: fee formula, attestation submission path and deadline, production key backend, SAC batch size, Solidity/EntryPoint versions.

## 8. Task card template

Each task gets one file:

```markdown
# T-0NN: <imperative title>

- **Milestone:** M?  · **Size:** S/M/L  · **Hardness:** 1–5  · **Tags:** security-critical? review-sensitive? blocked-on-decision?
- **Recommended model / effort:** <model · effort> — <one-line reason>
- **Depends on:** T-0xx, …  · **Parallel with:** T-0yy, …

## Goal
One paragraph: what exists after this task that didn't before.

## Read first
Exact docs and sections and ADRs (with links).

## Scope
- In: …
- Out: … (and which task covers it)

## Deliverables
Files/crates/contracts created or changed; docs to update (status markers 📐 → ✅, CLAUDE.md table rows).

## Acceptance criteria
- [ ] Runnable checks (commands) that must pass
- [ ] Behavioural checks (e.g. "BBSC rejects a ballot after `end`")
- [ ] Docs updated; `graphify update .` run

## Risks / notes
Security notes, gotchas, legacy code to reuse (with paths), open questions → ask the user / write an ADR.
```

## 9. Deliverables of this planning session

1. **`.claude/tasks/README.md`**, the index:
   - a table with ID, title, milestone, size, hardness, model · effort, depends on, tags, status;
   - a Mermaid dependency graph per milestone;
   - a "critical path" note.
   (Use a different location if the user chose one in §2.)
2. **One card per task** at `.claude/tasks/T-0NN-<slug>.md`, from the template above.
3. **Optionally**, GitLab issues created with `glab`, only after the user approves the plan, with each card's content as the issue body.
4. A short closing summary for the user:
   - task count per milestone;
   - which tasks need the strongest model;
   - which tasks are blocked on decisions;
   - a suggested first sprint.

Check every link in the new files and render the Mermaid graphs before finishing. Handoff 01 §8 describes how. Then run `graphify update .`.
