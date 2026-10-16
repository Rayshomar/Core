# Handoff 03 — ADRs for the Roadmap Decisions D-01–D-25

> **Start a session with:** `Read .claude/handoff/03-decision-adrs.md and carry it out.`
>
> **Who runs it:** the owner with an assistant session, *not* a bot. ADRs are process files (`docs/adr/`), and the owner is the decider.
>
> **Recommended model / effort:** **Opus 5.5 at `high`.** The decisions are already made. The work is writing them up carefully and keeping some fifteen documents consistent, not adversarial reasoning.
>
> **Written:** 2026-10-16, at the end of the Handoff 02 session. This file and the roadmap draft [02-roadmap-draft.md](02-roadmap-draft.md) are **uncommitted**: run `git status` first. Never commit, push or change GitLab without asking.

---

## 1. Mission

On 2026-10-16 the owner accepted the decisions D-01–D-25 (batches A–D of [the roadmap draft §4](02-roadmap-draft.md#4-decisions-to-confirm)), exactly as recommended there. The 53 planning issues in GitLab (#19–#71) cite them, and each issue says it goes to the planner only after its decisions are ADRs on `main`.

This session:

1. writes the ADR files, numbered from **ADR-0064**, grouped as in §4 or as the owner prefers;
2. updates the docs each ADR settles: **Proposed** and ❓ markers, new requirement IDs, the ADR index, and the status lines of the BA sections it refines;
3. after the owner's OK, records in GitLab which ADR holds each D-number (§7).

**Not in scope:** new decisions (D-26–D-31 stay open), code, task issues. **Don't reopen or reinterpret a decision.** If writing one up shows a conflict with a BA section, another decision or a doc, or a detail the decision leaves open, stop and ask the owner with options, as in Handoff 02.

## 2. Working agreement with the owner

- Interactive: propose, explain briefly, let the owner decide. Use **AskUserQuestion** with 3–4 options, the recommended one first (owner's standing preference).
- Before writing, ask at most about 4 questions, for example:
  - **Grouping:** the 16 ADRs of §4 (recommended), one ADR per decision, or fewer, larger ADRs.
  - **Merge requests:** batches A and B first (they unblock #19 and everything up to Demo 1), then C, then D; or everything in one MR.
  - **Status:** write the ADRs as `Accepted` with date 2026-10-16 (the owner decided in the roadmap session; recommended), or as `Proposed` for the owner to flip in the MR.
  - **GitLab afterwards:** a comment on each affected planning issue mapping its D-numbers to ADRs (recommended), editing the issue bodies, or nothing.
- Checkpoint after the **first** ADR, so the owner sees the format and depth before the rest are written.

## 3. Read first

1. [CLAUDE.md](../../CLAUDE.md): conventions, requirement IDs, and the "When you change X, update Y" table.
2. [docs/adr/README.md](../../docs/adr/README.md), the [template](../../docs/adr/0000-template.md), and [BA-01](../../docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation), plus every BA section that §4 says an ADR refines.
3. [The roadmap draft](02-roadmap-draft.md): §4 (each decision with its context and the BA section it settles), §5 (notes for the planner), §10 (roadmap IDs → issue numbers). It is in the working tree, not on `main`.
4. The docs listed in §5 below, for the ADR you are writing.
5. `~/.config/rayshomar/claude/workflow.md`: MRs that touch `docs/adr/` always end with the reviewer's `needs_owner`.

## 4. Decisions and suggested ADRs

The numbers are suggestions; assign them in the order the ADRs are written. "Refines" lists the BA sections whose **status line** gets `Refined by [ADR-NNNN](NNNN-title.md)`. "Unblocks" lists the planning issues that cite the decision.

### Batch A (write first: needed by M0 and M1)

| ADR | Title (suggested) | Decisions | Refines | Unblocks |
|---|---|---|---|---|
| 0064 | Check requirement-ID coverage in CI | D-01 | BA-01 (point 4) | #19 |
| 0065 | Canonical encodings for the configuration, ballot parameters, replacements and statistics | D-03, D-04, D-20, D-21 | BA-21 (follow-up: `config_hash` encoding), BA-05 (`params_hash`), BA-18 (points 3 and 5) | #20, #24, #26, #58, #59 |
| 0066 | Adopt the implementation conventions | D-05 | none (the items are **Proposed** in src/Design.md, data formats §5, wasm/Design.md) | #20, #33, #47, #49 |
| 0067 | Require user presence and verification in WebAuthn assertions | D-06 | BA-12 | #22, #30, #64 |

D-20 and D-21 belong to batch D but fit 0065; split them out if the owner prefers.

### Batch B (needed by M3–M6)

| ADR | Title (suggested) | Decisions | Refines | Unblocks |
|---|---|---|---|---|
| 0068 | Authenticate party submissions on the no-chain board | D-08 | BA-10 (point 3) | #34, #35, #38, #45 |
| 0069 | Define the insecure-dev backend and encrypt DKG payloads with HPKE | D-09, D-10 | BA-06 (point 2), BA-22 (point 1, *q* = 1) | #26, #36, #39 |
| 0070 | Keep Core's key share in a schema outside backups | D-11 | BA-07 (point 4) | #34, #40 |
| 0071 | Adopt the verification and invalid-partials failure reasons | D-12 | BA-16, BA-23 (point 3), BA-19 (point 3) | #26, #28, #37, #38, #42, #60 |
| 0072 | Define the release manifest format | D-13 | BA-24 | #44, #45, #49, #65 |
| 0073 | Use one envelope for sealed secrets, keystores and share backups | D-14 | BA-08 (point 8) | #39, #43, #63 |

### Batch C (contracts; #25 and #26 start soon)

| ADR | Title (suggested) | Decisions | Refines | Unblocks |
|---|---|---|---|---|
| 0074 | Verifiers attest from their own accounts | D-17 | BA-22 (point 2) | #28, #55 |
| 0075 | Pin the contract toolchain | D-18 | BA-13 (follow-up: Solidity and EntryPoint versions) | #25, #26, #29, #31 |
| 0076 | Defer seven Proposed features until after v1 | D-19 | BA-26 (points 3 and 6), BA-22 (point 5), BA-08 (point 9), BA-13 (point 2) | #27, #30, #44, #64 |

ADR-0075 decides Solidity, OpenZeppelin and Safe now and leaves the EntryPoint version ❓ until the #25 research. A later ADR refines it then.

### Batch D (needed by M7 and M8)

| ADR | Title (suggested) | Decisions | Refines | Unblocks |
|---|---|---|---|---|
| 0077 | Encrypt token-only registration tokens to the organizer | D-22 | BA-18 (point 4) | #59 |
| 0078 | Archive attempts as IPFS CAR files | D-24 | BA-11 (point 7) | #56 |
| 0079 | Set the backup and request-log retention defaults | D-25 | BA-19 (point 6), BA-27 (point 5) | #53, #63 |

### No ADR needed (roadmap only)

D-02 (the package mirror and toolchain; #19 implements and documents it), D-07 (Demo 1 staging; stated in the planning issues), D-15 (demo page; #49), D-16 (provisional values; configuration and Swagger), D-23 (provisional fee estimate; #52, #62). Mention them in no ADR unless the owner asks.

### Open, not part of this session

D-26 (canonical tally, after #21), D-27 (conformance-suite location, at #70), D-28 (production secret backends, at #69), D-29 (v1 values, after #66), D-30 (fee formula, after #66), D-31 (production threshold backend, after #68).

### Accepted wording

Write each ADR's *Decision* from these, and its *Context* from the roadmap draft §4 and the BA section it refines.

| ID | Accepted decision |
|---|---|
| D-01 | Requirement-ID coverage check in CI: every ID cited in code or tests exists in the docs and is not struck through (error); every ID of a ✅ section is cited by at least one test (error); a coverage report per document. |
| D-03 | `ElectionConfig` is defined once as a Solidity struct in `contracts/src/interfaces/` and bound in Rust with alloy's `sol!`. `config_hash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`: the configuration group of contracts/Design.md §2.1 plus the party list and *t*, not the eligibility root or leaf list (BA-21 point 6). |
| D-04 | Each ballot type defines a Solidity-ABI parameter struct; the parameter bytes are `abi.encode(type_id, params_struct)` and `params_hash = keccak256(bytes)`. The JSON form is only the API's view. |
| D-05 | Conventions: `/v1` API prefix, a typed error enum mapped to HTTP, `tracing` structured logs, Prometheus metrics, UUID v7, alloy for EVM access and ABI encoding, `serde-wasm-bindgen`, module path `/v1/wasm/<module>/<version>/<file>`. |
| D-06 | WebAuthn assertions: require the UP and UV flags, `type = webauthn.get`, and the challenge equal to the signed hash; the same rule in Rust (Core-API, CLI) and in the SAC. |
| D-08 | No-chain mode: (a) authorities sign each DKG message and partial with their SSK over `keccak256` of the board payload, naming their leaf; verifiers sign attestations with their account key; Core-API checks signature and membership before appending and stores the signature in the entry. (b) Core-API serves the board log (entries and signatures) so clients verify it themselves. (c) No-chain elections are marked as test elections in the API and the board's configuration entry. (d) `board_entry` is append-only by trigger and DB grants. |
| D-09 | DKG point-to-point payloads use HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305; `info` bound to `session_id`, round and recipient. A post-quantum hybrid stays research (T33). |
| D-10 | `insecure-dev`: Core-API is the dealer. It generates an ordinary TFHE key and CRS, encrypts the client key under a random key *K*, Shamir-splits *K* (*t* of *n*) and sends each share HPKE-encrypted. A "partial" is the party's share with its signature; `combine` rebuilds *K*. Fewer than *t* partials reveal nothing about *K*; combining exposes the whole key, acceptable only because the backend is never released (it deliberately breaks P3 and KG-01–KG-05). *q* = 1 is allowed only with `insecure-dev`. |
| D-11 | Core's DSK share lives in a separate schema (for example `core_secret`) that backup jobs exclude; db/README.md documents the backup configuration. |
| D-12 | The failure reasons `verification_timeout` (Closed → Failed after the verification window) and `invalid_partials` (after the result window) are adopted, so no attempt can hang on chain (S12). A scheduled start with missing authorities keeps the attempt in Ready and reports it. |
| D-13 | Release manifest: canonical JSON (RFC 8785) listing every artifact (name, SHA-256, size), the CLI and agent binaries, the approved backend IDs and the protocol and TFHE-rs versions; detached Ed25519 signatures, valid with *k* of *m* trusted maintainer keys; trust lists configured in Core-API and built into the CLI; a development key signs development manifests and is never in a release trust list. Who signs stays ❓ (governance). |
| D-14 | One versioned envelope for `SealedSecret`, the CLI keystore and share backups: Argon2id (parameters in the header) and XChaCha20-Poly1305; the header carries version and kind, and backups bind `session_id`, party index and `backend_id` as associated data. Passphrase unlock first; OS keychain later. |
| D-17 | Verifiers send `attestTally` and `attestResult` as plain transactions from their own accounts (the approved addresses), through an RPC endpoint they choose, paying their own gas; no sponsorship in v1. |
| D-18 | The newest stable Solidity 0.8.x, pinned; OpenZeppelin Contracts 5.x (`MerkleProof`, `P256`, `WebAuthn`, `Create2`); Safe for the DSC. The EntryPoint version is the newest one the target chains' bundlers support, chosen from the #25 research. |
| D-19 | Deferred after v1: allowed origins (BA-26 point 6), the eligibility cache (eligibility §4), verifiers' signed disagreement reports (BA-22 point 5), signed refusals by the bundler endpoint (BA-26 point 3), the agent's fully unattended mode beyond running all rounds after one round-0 approval (BA-08 point 9), anchoring the no-chain head hash (data formats §6), Core-API's own bundler (BA-13). |
| D-20 | Replacement authorization: a signature over `keccak256("rayshomar/replace/v1" ‖ reg_msg_new)`, made the way the old credential's kind signs a PoP. |
| D-21 | Registration statistics are an ABI-encoded struct (consistent with D-04) with the fields of BA-18 point 5, published as a BlobRef. |
| D-22 | In `token_only` elections Core-API returns the registration tokens HPKE-encrypted (D-09 suite) to an organizer-supplied X25519 key. |
| D-24 | The attempt archive uses IPFS's CAR format. |
| D-25 | Backup retention *B* ≤ 30 days; request logs of the bundler endpoint kept ≤ 7 days. |

## 5. Docs each ADR updates

A starting point. **Grep for each topic's Proposed / ❓ wording** to find every place, and update only what the ADR settles.

| ADR | Docs |
|---|---|
| 0064 | CLAUDE.md conventions paragraph if it mentions the check (process file: ask first); README/CONTRIBUTING are #19's job |
| 0065 | data formats §3 (`config/v1` encoding, `replace/v1` no longer Proposed), ballot types §1 (parameter encoding), eligibility §2–3 and §6 (replacement, statistics), key generation §1, contracts §2.1 (`ElectionConfig` location) |
| 0066 | src/Design.md §3, §4, §10–12 (Proposed conventions), data formats §5 (UUID v7), wasm/Design.md §3 and §8, CLAUDE.md "Key Dependencies" (alloy is no longer only planned; process file) |
| 0067 | eligibility §1 and §4, ballot submission §2.2 (BS-04, WebAuthn form), wasm/Design.md §4, contracts §3 |
| 0068 | data formats §6, ballot submission §7, src/Design.md §7, db/Design.md §4.16 (trigger no longer Proposed) |
| 0069 | key generation §4 (KG-09 algorithm) and §7 (`insecure-dev` row), threshold decryption §3 (TD-02's Proposed *q* = 1), db/Design.md §4.3 (`attestations_required`) |
| 0070 | db/Design.md §4.10 and §5, src/Design.md §8, key generation §6 |
| 0071 | overview §8 (the state diagram's "timeout (proposed)" and the §8.1 table), contracts §2.2, ballot submission §5 (BS-19), threshold decryption §4, src/Design.md §5, db/Design.md (`failure_reason` values), security model S12 status. CLAUDE.md: a state or transition change also touches these four places |
| 0072 | data formats §3 (exception paragraph) and §7, wasm/Design.md §8, key generation §7 |
| 0073 | key generation §6 and §8, wasm/Design.md §3, §5 and §11 |
| 0074 | threshold decryption §3 and §6, contracts §10 |
| 0075 | contracts §9 and §10 |
| 0076 | overview §12.3 ("Allowed origins"), eligibility §1 and §4, contracts §3, db/Design.md §4.3 (`allowed_origins`), client obligations §8, data formats §6, security model §6 table |
| 0077 | eligibility §2 and §6 |
| 0078 | data formats §4, src/Design.md §13 |
| 0079 | src/Design.md §8 and §11, db/Design.md §5, client obligations §9 |

For every ADR, also: a row in the [ADR index](../../docs/adr/README.md); the status line of each refined BA section; new abbreviations (for example HPKE, CAR, RFC 8785/JCS) in [overview §12.1](../../docs/overview.md#121-abbreviations).

## 6. Conventions and pitfalls

- **BA sections and accepted ADRs are never rewritten.** Only their status line changes, for example `- **Status:** Accepted · Refined by [ADR-0071](0071-verification-and-invalid-partials-failures.md)`. The new ADR names them on its *Refines* line. [docs/foundations.md](../../docs/foundations.md) is never edited.
- **Requirement IDs.** A new testable MUST/SHOULD in `docs/protocols/` or `docs/security-model.md` gets the next free ID of its document. Current maxima: BT-13, BS-23, DF-06, EL-12, KG-18, TD-14, CO-33, SM-39. Never renumber; list added IDs in the ADR's *Implementation impact*. RFC 2119 words appear only in those two places.
- **Status markers:** nothing is implemented yet, so *Built code affected* is "none" and no marker moves to `📐 since ADR-NNNN`.
- **Implementation impact** names the planning issues each ADR unblocks (§4) and their milestone, so the planner can cite the ADR.
- **Diagrams and links:** Mermaid only; no `&` in linked headings; no `;` in sequence-diagram messages. Check every link and anchor (GitLab-style slugs), and render every changed diagram. On this machine `mmdc` works through npx with the system Chrome: `npx -y -p @mermaid-js/mermaid-cli@11 mmdc -p pptr.json -i in.mmd -o out.png`, with `pptr.json` = `{"executablePath":"/usr/bin/google-chrome-stable","args":["--no-sandbox","--headless=new"]}`.
- **Git and GitLab conventions:** one issue per MR; branch `<issue>-<slug>`; commit subject `#<issue> Doc(adr): …` (see `git log`). Ask before creating the issue, the branch, the commit or the MR.

## 7. After the ADRs are merged (owner's OK first)

- On each planning issue listed under "Unblocks" in §4, a comment such as "Decisions recorded: D-03 → ADR-0065, D-12 → ADR-0071", or the owner's preferred form (§2). Use the GitLab-owner MCP. Avoid rewriting the issue bodies unless the owner asks; they are long and were generated.
- In [the roadmap draft](02-roadmap-draft.md) §4: replace the suggested group names in the *ADR* column with the ADR numbers.
- The assistant memory note `implementation-roadmap` (in `~/.claude/projects/-home-parsa-Dev-Rayshomar-Core/memory/`): record that the ADRs exist and which D-numbers remain open.
- Tell the owner which planning issues are now ready for the planner: #19 needs ADR-0064 and a GitLab runner that reaches the package mirror.

## 8. Deliverables

1. ADR files from 0064, the index rows, the BA status lines and the doc updates of §5; all links checked and changed diagrams rendered.
2. Per batch, if the owner wants: an issue and an MR (not merged by the session).
3. After merge and the owner's OK: the GitLab comments of §7 and the draft and memory updates.
4. A short closing summary: each ADR with what it refines, new requirement IDs, docs changed, planning issues unblocked, and anything still left for the owner.
