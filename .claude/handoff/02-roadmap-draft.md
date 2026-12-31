# Roadmap Draft: Milestones and Planning Issues

> **Status:** Approved by the owner on 2026-10-16; decisions D-01–D-25 accepted; planning issues created in GitLab as #19–#71 ([§10](#10-gitlab-issue-numbers)) · **Written:** 2026-10-16 by an assistant session running [Handoff 02](02-task-planning.md) · Not committed.
>
> This draft turns the design into milestones and planning issues. The planner bot turns each planning issue into at most 10 task issues; this draft does not write task issues. Requirement IDs, BA sections and terms are those on `main` (2026-10-16).

---

## 1. Summary

Choices made in this session (2026-10-16):

| Question | Owner's choice | Effect on the plan |
|---|---|---|
| First demo | **No-chain election, end to end, with browser voting** | Demo 1 = M5 + M6: Core-API on the DB board, `insecure-dev` keys, CLI key holders and verifiers, and voters registering and voting in a browser. It is the target of the group milestone "Rayshomar: Revive" (due 2026-12-04). |
| Capacity | **Bots + a human developer on contracts** | Two tracks. The bots build M0, M1, M3–M6. The human developer builds M2 (contracts) in parallel, once the shared hashing and Merkle code (M1-1, M1-3) is merged. |
| Low-risk | **Infra and plumbing slices** | `Low-risk` on M0-1, M3-2, M5-4, M7-8 and M8-5 only. |
| Decisions | **Confirmed with this draft** | §4 lists every decision a slice needs, with a recommendation. The owner accepted batches A–D as recommended (2026-10-16); a later session writes them up as ADRs (from 0064). A slice goes to the planner only after its ADRs are merged. |

The plan has **10 milestones** and **53 planning issues**. Demo 1 needs 23 of them on the bot track (about 155 tasks) and the human track needs 8 (about 50 tasks). §3 explains why 2026-12-04 is at risk and which levers exist.

## 2. Milestones

| Milestone | What exists afterwards | Track | Planning issues |
|---|---|---|---|
| **M0 Foundations** | The repo builds anywhere; GitLab CI runs fmt, clippy, tests, forge and the requirement-ID check | Bots | 1 |
| **M1 Protocol crate** | Shared hashing, encodings, Merkle tree, signature checks, safe TFHE handling and the first complete ballot type; evidence on tally determinism | Bots | 5 |
| **M2 Contracts** | BBSC, SAC, PSC and DSC per [contracts/Design.md](../../contracts/Design.md), with deployment scripts and gas snapshots; ERC-4337 feasibility checked | Human (+ bots for conformance tests) | 8 |
| **M3 Core-API on the DB board** | Elections, participants, registration, the attempt state machine and a DB board that enforces the BBSC's rules | Bots | 6 |
| **M4 Crypto in Core** | `insecure-dev` DKG and decryption; ballot encryption and verification; Core's key share; the cipher tally and Finishing | Bots | 4 |
| **M5 CLI and no-chain end to end** | `rayshomar-cli` for voters, key holders and verifiers; a complete no-chain election in CI | Bots | 4 |
| **M6 Browser voting** | Signing and encryption modules in the browser, served by Core-API with pinned digests; a minimal demo page | Bots | 3 |
| **M7 EVM integration** | Elections run on Anvil and a public L2 testnet through BBSC, SAC, PSC and DSC (**Demo 2**) | Bots | 8 |
| **M8 v1 features** | All v1 ballot types, registration integrity, new attempts, `last_counts`, readiness report, cleanup and share backups, passkeys | Bots | 7 |
| **M9 Release and hardening** | Reproducible signed releases, benchmarked values, fee estimation, production-backend evaluation, production secret backends, client conformance suite, security reviews | Bots + owner | 7 |

Demo 1 is "Rayshomar: Revive". The production threshold backend is implemented after its ADR (M9-4), in a later milestone not planned here.

```mermaid
flowchart LR
    M0["M0 Foundations"] --> M1["M1 Protocol crate"]
    M1 --> M2["M2 Contracts<br/>human track"]
    M1 --> M3["M3 Core-API on the DB board"]
    M3 --> M4["M4 Crypto in Core"]
    M4 --> M5["M5 CLI and no-chain e2e"]
    M4 --> M6["M6 Browser voting"]
    M5 --> M6
    M5 --> D1(["Demo 1: Revive"])
    M6 --> D1
    M2 --> M7["M7 EVM integration"]
    D1 --> M7
    M7 --> D2(["Demo 2: on chain"])
    D1 --> M8["M8 v1 features"]
    M7 --> M8
    M7 --> M9["M9 Release and hardening"]
    M8 --> M9
    M9 --> V1(["v1"])
```

Dependencies between the planning issues of Demo 1 and the contracts track (an arrow means "must be merged first"):

```mermaid
flowchart TB
    subgraph S0["M0"]
        M0_1["M0-1 CI, workspace, builds"]
    end
    subgraph S1["M1 Protocol crate"]
        M1_1["M1-1 Hashing and encodings"]
        M1_2["M1-2 Research: bit-exact tally"]
        M1_3["M1-3 Credentials and Merkle"]
        M1_4["M1-4 TFHE layer"]
        M1_5["M1-5 Ballot types, single_choice"]
    end
    subgraph S2["M2 Contracts, human track"]
        M2_1["M2-1 Research: ERC-4337"]
        M2_2["M2-2 BBSC config and DKG"]
        M2_3["M2-3 BBSC ballots"]
        M2_4["M2-4 BBSC tally and result"]
        M2_5["M2-5 SAC k1 and P-256"]
        M2_6["M2-6 SAC WebAuthn"]
        M2_7["M2-7 PSC"]
        M2_8["M2-8 DSC, scripts, gas"]
    end
    subgraph S3["M3 Core-API on the DB board"]
        M3_1["M3-1 Foundations"]
        M3_2["M3-2 DB schema"]
        M3_3["M3-3 Board interface and log"]
        M3_4["M3-4 Elections and registration"]
        M3_5["M3-5 State machine and freeze"]
        M3_6["M3-6 Board rules"]
    end
    subgraph S4["M4 Crypto in Core"]
        M4_1["M4-1 insecure-dev keys"]
        M4_2["M4-2 Core DKG and share"]
        M4_3["M4-3 Encrypt and verify"]
        M4_4["M4-4 Tally and Finishing"]
    end
    subgraph S5["M5 CLI"]
        M5_1["M5-1 CLI and voter commands"]
        M5_2["M5-2 Key-holder agent"]
        M5_3["M5-3 Verifier commands"]
        M5_4["M5-4 No-chain e2e"]
    end
    subgraph S6["M6 Browser"]
        M6_1["M6-1 WASM pipeline, signing"]
        M6_2["M6-2 Browser encryption"]
        M6_3["M6-3 Serving, pins, demo page"]
    end
    M0_1 --> M1_1 & M1_2 & M2_1 & M3_1 & M3_2
    M1_1 --> M1_3 & M1_4 & M2_2 & M3_3
    M1_2 --> M1_5
    M1_4 --> M1_5
    M1_3 --> M2_3 & M2_5 & M3_4 & M3_6
    M2_2 --> M2_3 --> M2_4
    M2_3 --> M2_5
    M2_1 --> M2_5 & M2_7
    M2_4 --> M2_7
    M2_5 --> M2_6 & M2_7
    M2_6 --> M2_8
    M2_7 --> M2_8
    M3_1 --> M3_3 & M3_4
    M3_2 --> M3_3 & M3_4
    M1_5 --> M3_4
    M3_3 --> M3_5 & M3_6
    M3_4 --> M3_5
    M3_5 --> M3_6
    M1_4 --> M4_1
    M1_5 --> M4_1
    M4_1 --> M4_2
    M3_5 --> M4_2
    M4_2 --> M4_3
    M3_6 --> M4_3
    M4_3 --> M4_4
    M4_3 --> M5_1
    M4_1 --> M5_2
    M4_4 --> M5_2 & M5_3
    M5_1 --> M5_2 & M5_3 & M6_1
    M6_1 --> M6_2 --> M6_3
    M5_2 --> M5_4
    M5_3 --> M5_4
    M6_3 --> M5_4
```

## 3. Start order and critical path

**Bot track, in the order the planning issues should go to the planner** (one job at a time, so this order is also the critical path to Demo 1):

| # | Planning issue | # | Planning issue |
|---|---|---|---|
| 1 | M0-1 CI, workspace and builds | 13 | M4-1 Threshold keys with `insecure-dev` |
| 2 | M1-1 Hashing, encodings and blob references | 14 | M4-2 Core's DKG party and key share |
| 3 | M1-2 Research: bit-exact tally (FEAS-03) | 15 | M4-3 Ballot encryption and verification |
| 4 | M1-3 Credentials, signatures and the eligibility tree | 16 | M5-1 CLI foundation and voter commands |
| 5 | M1-4 TFHE layer | 17 | M6-1 WASM pipeline and signing module |
| 6 | M1-5 Ballot-type framework and `single_choice` | 18 | M6-2 Browser encryption |
| 7 | M3-1 Core-API foundations | 19 | M4-4 Cipher tally and Finishing |
| 8 | M3-2 Core DB schema | 20 | M5-2 Key-holder agent |
| 9 | M3-3 Board interface and the DB board's log | 21 | M5-3 Verifier and audit commands |
| 10 | M3-4 Elections, participants and registration | 22 | M6-3 Serving, pinned digests, demo page |
| 11 | M3-5 State machine and the eligibility freeze | 23 | M5-4 No-chain e2e in CI → **Demo 1** |
| 12 | M3-6 The BBSC's rules on the DB board | | |

The browser slices (17, 18) come before the tally (19), so the Interface team can start integrating registration and voting while the counting side is finished, and the first proof-time number on a phone (BA-09) arrives early.

After Demo 1: M8-1 (the remaining ballot types, which the Interface needs for the legacy election types), then M7-1 … M7-8 (**Demo 2**, once M2 is merged), then M8-2 … M8-7, then M9. M9-4 (production-backend evaluation) has the longest lead time and may start whenever capacity allows; it is owner-heavy research.

**Human track:** M2-1 → M2-2 → … → M2-8. M2-1 can start at once. M2-2 starts when M1-1 is merged, and M2-3 needs M1-3 too.

**Is 2026-12-04 reachable?** Rough arithmetic, to be checked against the real rate after M0 and M1:
- 23 planning issues, about 155 tasks (fewer if conformance tests are grouped as §5 suggests).
- Each task is a developer job, a reviewer job and about half a rework cycle; with the planner jobs, that is about 400 bot jobs in the 49 days to 2026-12-04, so **about 8 jobs a day, every day**, plus about 3 merges a day by the owner. On the Pro plan with `MAX_JOBS=1`, that is unlikely.
- If the human track's conformance tests are written by the developer bot (§5), add about 20 bot tasks.

The owner may move to the Max plan (2026-10-16), which makes lever 4 likely; the estimate is re-checked after M0 and M1 either way.

Levers, in the order I would use them:
1. **Measure first:** after M0-1 and M1-1, compare the real rate with the estimate and decide.
2. **Narrow Demo 1 for 2026-12-04 ("Demo 1a")**: participants register, the DKG runs with CLI authorities, and voters encrypt in the browser and get their ballots verified by no-chain Core (start order 1–18, about 115 tasks). Tally, decryption and the CI e2e follow.
3. Review security-critical work **per milestone** instead of per slice for M3–M5, whose code runs on the development backend (saves about 10 tasks).
4. More capacity: a larger plan or `MAX_JOBS=2`, using the parallel branches in the graph above (for example M3 next to M1-4/M1-5).
5. The human developer joins the bot track after M2-4.

**Slices blocked on decisions or research** (beyond their ADR batch, §4):

| Slice | Waits for |
|---|---|
| M1-5 (the tally task only), M4-4, M5-3 | M1-2 research → D-26 canonical tally computation |
| M2-5, M2-7 | M2-1 research → EntryPoint version (D-18) |
| M7-3 fee check | Provisional estimate (D-23) until M9-3 |
| M9-3 | M9-2 benchmarks → fee formula (D-30) |
| Production threshold backend (after v1 roadmap) | M9-4 evaluation → ADR (D-31) |
| Final values: deadlines, size limits, cap, SAC batch size, `min_counted` floor, verifier pinning period, *B* | M9-2 benchmarks → D-29 |

## 4. Decisions to confirm

Each row is a decision some slice needs. **The owner accepted every recommendation of batches A–D on 2026-10-16**; D-26–D-31 stay open until their research or slice. They are recorded as ADR-0064–0068 (issue #72, MR !10, merged 2026-10-16); the *ADR* column names each one. "Roadmap" means no ADR is needed, because nothing in the design changes.

### Batch A: before M0 and M1

| ID | Decision | Recommendation | Settles | ADR | Blocks |
|---|---|---|---|---|---|
| D-01 | Requirement-ID coverage check in CI | Adopt. First version: every ID cited in code or tests exists in the docs and is not struck through (error); every ID of a ✅ section is cited by at least one test (error); a coverage report per document | BA-01 point 4 (**Proposed**) | [ADR-0064](../../docs/adr/0064-development-conventions-and-toolchain.md) | M0-1 |
| D-02 | Package mirror and toolchain | Move the Nexus source replacement out of the repo's `.cargo/config.toml` into the CI runner's and developers' own Cargo config (documented), so the open-source repo builds against crates.io by default. Pin Rust (≥ 1.94) in `rust-toolchain.toml` | Repository fact in Handoff 02 §4 | Roadmap | M0-1 |
| D-03 | BBSC configuration struct and `config_hash` | Define `ElectionConfig` once, as a Solidity struct in `contracts/src/interfaces/`, and bind it in Rust with alloy's `sol!`. `config_hash = keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`: the configuration group of [contracts §2.1](../../contracts/Design.md#21-state) plus the party list and *t*, but not the eligibility root or leaf list ([BA-21](../../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) point 6) | BA-21 follow-up; data formats §3 (**Proposed**) | [ADR-0065](../../docs/adr/0065-canonical-encodings.md) | M1-1, M2-2 |
| D-04 | Canonical encoding of ballot parameters | Each ballot type defines a Solidity-ABI parameter struct; the parameter bytes are `abi.encode(type_id, params_struct)` and `params_hash = keccak256(bytes)`. The JSON form is only the API's view | Gap: [ballot types §1](../../docs/protocols/ballot-types.md#1-the-ballot-type-framework) says "canonical encoding" without defining it | [ADR-0065](../../docs/adr/0065-canonical-encodings.md) | M1-5 |
| D-05 | Implementation conventions | Adopt the **Proposed** conventions: `/v1` API prefix, a typed error enum mapped to HTTP, `tracing` structured logs, Prometheus metrics, UUID v7, alloy for EVM access and ABI encoding, `serde-wasm-bindgen`, module path `/v1/wasm/<module>/<version>/<file>` | [src/Design.md](../../src/Design.md), [data formats §5](../../docs/protocols/data-formats.md#5-api-and-identifier-conventions), [wasm/Design.md](../../wasm/Design.md) (**Proposed**) | [ADR-0064](../../docs/adr/0064-development-conventions-and-toolchain.md) | M1-1, M3-1, M6-1 |
| D-06 | WebAuthn assertion policy | Require the UP and UV flags, `type = webauthn.get`, and the challenge equal to the signed hash; the same rule in Rust (Core-API, CLI) and in the SAC | Gap in [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M1-3, M2-6 |
| D-07 | Staged delivery for Demo 1 | Demo 1 ships `single_choice` only, the `single` re-voting policy only, no credential replacement (refused), no start while any authority is unregistered (no exclusion path), the leaf list without registration statistics, no readiness report, and browser keys without passkeys. Each missing feature **refuses** rather than weakens a MUST; all of them land in M8 before v1 | Ordering only | Roadmap | M3-4, M3-5, M4-3 |

### Batch B: before M3, M4 and M5

| ID | Decision | Recommendation | Settles | ADR | Blocks |
|---|---|---|---|---|---|
| D-08 | No-chain mode details | (a) Authorities sign each DKG message and partial with their SSK over `keccak256` of the board payload, naming their leaf; verifiers sign attestations with their account key; Core-API checks signature and membership before appending and stores the signature in the entry. (b) Core-API serves the board log (entries and signatures) so clients verify it themselves. (c) No-chain elections are marked as test elections in the API and the board's configuration entry. (d) `board_entry` is append-only by trigger and DB grants | Gap: [data formats §6](../../docs/protocols/data-formats.md#6-no-chain-board-entries) and [ballot submission §7](../../docs/protocols/ballot-submission.md#7-no-chain-mode) cover only ballots; BA-10 point 3 and db/Design.md §4.16 (**Proposed**) | [ADR-0067](../../docs/adr/0067-bulletin-board-and-life-cycle.md) | M3-2, M3-3, M3-6, M5 |
| D-09 | DKG point-to-point encryption | HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305; `info` bound to `session_id`, round and recipient. A post-quantum hybrid stays research (T33) | [KG-09](../../docs/protocols/key-generation.md#4-message-transport) (**Proposed** X25519 + AEAD) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M4-1 |
| D-10 | `insecure-dev` behavior and *q* = 1 | Core-API acts as dealer: it generates an ordinary TFHE key and CRS, encrypts the client key under a random key *K*, Shamir-splits *K* (*t* of *n*) and sends each share HPKE-encrypted. A "partial" is the party's share with its signature; `combine` rebuilds *K*. Fewer than *t* partials reveal nothing about *K*, but combining exposes the whole key, which is acceptable only because the backend is never released ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend); it deliberately breaks P3 and KG-01–05). Allow *q* = 1 only with `insecure-dev`. *Alternative:* real linear shares of the LWE secret key: more realistic, much more work | BA-06 point 2 (not specified); BA-22 point 1 (**Proposed** *q* = 1) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M3-4, M4-1 |
| D-11 | Core's share outside backups | A separate schema (for example `core_secret`) holds the `core_dsk_share` rows; backup jobs exclude it; db/README.md documents the backup configuration | [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share) point 4 (**Proposed**) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M3-2, M4-2 |
| D-12 | Life-cycle details | Adopt the failure reasons `verification_timeout` (Closed → Failed after the verification window) and `invalid_partials` (after the result window), so no attempt can hang on chain (S12). A scheduled start with missing authorities keeps the attempt in Ready and reports it | [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-23](../../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle) point 3 (**Proposed**) | [ADR-0067](../../docs/adr/0067-bulletin-board-and-life-cycle.md) | M2-2, M2-4, M3-5, M3-6 |
| D-13 | Release manifest format | Canonical JSON (RFC 8785) listing every artifact (name, SHA-256, size), the CLI and agent binaries, the approved backend IDs and the protocol and TFHE-rs versions; detached Ed25519 signatures, valid with *k* of *m* trusted maintainer keys; trust lists configured in Core-API and built into the CLI; a development key signs development manifests and is never in a release trust list. Who signs stays ❓ (governance) and does not block code | [BA-24](../../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest) (**Proposed** / ❓) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M5-2, M5-3, M6-3, M9-1 |
| D-14 | Sealed secrets, keystore and share backups | One versioned envelope for `SealedSecret`, the CLI keystore and share backups: Argon2id (parameters in the header) and XChaCha20-Poly1305; the header carries version and kind, and for backups `session_id`, party index and `backend_id` as associated data. Passphrase unlock first; OS keychain later | [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent) point 8, [key generation §6](../../docs/protocols/key-generation.md#6-storing-dsk-shares) (**Proposed** / ❓) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M4-1, M5-1, M8-6 |
| D-15 | Demo page | A minimal open-source page in `wasm/demo/` for browser tests and demos; not a product, the Interface stays the product UI (BA-08 follow-up: an open-source voter client) | Scope | Roadmap | M6-3 |
| D-16 | Provisional values | Until the M9-2 benchmarks, configuration carries provisional defaults marked as such in Swagger: ballot cap 10, development deadline lengths, payload size limits from measured sizes, PSC retry margin of 2 messages, no `min_counted` floor beyond 1. Final values come by ADR (D-29) | BA-09, BA-13, BA-16, BA-20, BA-22 (values ❓) | Roadmap | M2-3, M2-7, M3-4, M4-3 |

### Batch C: contracts

| ID | Decision | Recommendation | Settles | ADR | Blocks |
|---|---|---|---|---|---|
| D-17 | How verifiers submit attestations | Plain transactions from the verifiers' own accounts (the approved addresses), through an RPC endpoint they choose, paying their own gas; no sponsorship in v1 | [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations) point 2 (**Proposed** / ❓) | [ADR-0067](../../docs/adr/0067-bulletin-board-and-life-cycle.md) | M2-4, M7-6 |
| D-18 | Solidity, EntryPoint and libraries | Now: the newest stable Solidity 0.8.x, pinned; OpenZeppelin Contracts 5.x (`MerkleProof`, `P256`, `WebAuthn`, `Create2`); Safe for the DSC. After M2-1: the newest EntryPoint version that the target chains' bundlers support | [contracts §10](../../contracts/Design.md#10-open-questions), BA-13 follow-up (❓) | [ADR-0064](../../docs/adr/0064-development-conventions-and-toolchain.md) | M2-2 (Solidity), M2-5, M2-7 (EntryPoint) |
| D-19 | Deferred after v1 | Allowed origins (BA-26 point 6), the eligibility cache (eligibility §4), verifiers' signed disagreement reports (BA-22 point 5), signed refusals by the bundler endpoint (BA-26 point 3), the agent's fully unattended mode beyond running all rounds after one round-0 approval (BA-08 point 9), anchoring the no-chain head hash (data formats §6), Core's own bundler (BA-13) | Several **Proposed** items | [ADR-0068](../../docs/adr/0068-v1-scope-archive-and-retention.md) | M2-6, M5-2, M8-7 |

### Batch D: before M7 and M8

| ID | Decision | Recommendation | Settles | ADR | Blocks |
|---|---|---|---|---|---|
| D-20 | Replacement authorization | Adopt `keccak256("rayshomar/replace/v1" ‖ reg_msg_new)`, signed the way the old credential's kind signs a PoP | [BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility) point 3 (**Proposed**) | [ADR-0065](../../docs/adr/0065-canonical-encodings.md) | M8-2 |
| D-21 | Registration statistics format | An ABI-encoded struct (consistent with D-04) with the fields of BA-18 point 5, published as a BlobRef | BA-18 point 5 (**Proposed**) | [ADR-0065](../../docs/adr/0065-canonical-encodings.md) | M8-2 |
| D-22 | Tokens in `token_only` elections | Adopt: Core-API returns the tokens HPKE-encrypted (D-09 suite) to an organizer-supplied X25519 key | BA-18 point 4 (**Proposed**) | [ADR-0066](../../docs/adr/0066-cryptographic-building-blocks.md) | M8-2 |
| D-23 | Fee estimate before the formula exists | A provisional upper bound from the components of [overview §8.3](../../docs/overview.md#83-starting), with per-chain gas constants in configuration, labelled provisional; the final formula follows M9-2 (D-30) | Overview §8.3, BA-17 (❓) | Roadmap | M7-3, M8-5 |
| D-24 | Archive format | IPFS CAR | [BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability) point 7 (**Proposed**) | [ADR-0068](../../docs/adr/0068-v1-scope-archive-and-retention.md) | M7-7 |
| D-25 | Retention defaults | Backup retention *B* ≤ 30 days; request logs of the bundler endpoint ≤ 7 days | BA-19 point 6, BA-27 point 5 (**Proposed**) | [ADR-0068](../../docs/adr/0068-v1-scope-archive-and-retention.md) | M7-4, M8-6 |

### Later: after research, benchmarks or when the slice comes up

| ID | Decision | When | Blocks |
|---|---|---|---|
| D-26 | Canonical tally computation (operation order, PBS kind, determinism flags, reference backend) | After M1-2 ([FEAS-03](../../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact)) | M1-5 tally task, M4-4, M5-3 |
| D-27 | Where the client conformance suite lives (recommendation: `conformance/` in this repo, run by `rayshomar-cli`) | At M9-6 ([client obligations §9](../../docs/protocols/client-obligations.md#9-open-questions)) | M9-6 |
| D-28 | Which production secret backends to build (Vault, cloud KMS, HSM) | At M9-5 (BA-07 point 3) | M9-5 |
| D-29 | v1 values: deadline defaults, ballot-size limits, ballot cap, SAC batch size, `min_counted` floor, verifier pinning period, *B* | After M9-2 (BA-09, BA-16) | M9 |
| D-30 | Fee formula | After M9-2 | M9-3 |
| D-31 | Production threshold backend | After M9-4 ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend) point 4) | The production-backend milestone |

## 5. Notes that apply to every planning issue

The planner reads these with each planning issue; the issue bodies don't repeat them.

- **Conformance first** ([BA-01](../../docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4, [ADR-0073](../../docs/adr/0073-conformance-tests-on-the-issue-branch-and-reviews-in-the-issue-mr.md)). Security-critical tasks get a `Conformance` task first, committed to the issue branch with no MR of its own, disabled with `#[ignore = "pending #<issue>"]` or `vm.skip(true)`. **Group conformance tests by feature**: one conformance task may cover several requirements of one slice, within the size limit, so a slice does not double its task count requirement by requirement.
- **No review task** ([ADR-0073](../../docs/adr/0073-conformance-tests-on-the-issue-branch-and-reviews-in-the-issue-mr.md), replacing the review task of this draft: an MR adding `docs/reviews/<date>-<slice>.md`, findings as `Bug` issues). Once all tasks are closed, the reviewer reviews the issue MR, as its security review when the issue is security-critical. Findings stay in that MR and are fixed there, never filed as issues.
- **Models.** The developer runs Sonnet at high effort by default. The planner adds `model:opus` for hardness 3 and up and `effort:medium` for docs-only or mechanical tasks; `Security-critical` tasks get Opus automatically. Each issue below gives the expected mix.
- **Docs in the same MR.** Each task cites its requirement IDs in rustdoc, NatSpec or SQL comments and in its tests, and updates the status markers and the docs listed in CLAUDE.md's "When you change X, update Y" table. Run `graphify update .` after code changes.
- **Process files.** MRs that touch `.gitlab-ci.yml`, `.claude/`, `CLAUDE.md`, `docs/adr/` or `docs/foundations.md` always go to the owner.
- **Heavy TFHE tests.** Keep the default CI job fast; put FHE-heavy tests in a separate job (release profile, scheduled or manual).
- **wasm32-clean crates.** From M1-4 on, the `protocol` crate and the module `rlib`s must also compile for `wasm32-unknown-unknown` with their client features; CI checks it.
- **Human track (M2).** These planning issues are not `Low-risk`. The owner assigns implementation tasks to the human developer. Whoever writes a slice's conformance tests must not implement them: by default the developer bot (Opus) writes the conformance tests and the human implements. The reviewer bot reviews both.
- **`Depends on` lines.** The draft IDs (M1-1, …) are replaced by GitLab issue numbers when the issues are created; decisions are cited as their ADR numbers once written.

## 6. Planning issues

Each issue below is written in the template of Handoff 02 §9; in GitLab, the bold lead-ins become the template's `##` headings. *Start* is the position in §3's order (H = human track).

### M0 Foundations

#### M0-1 · Set up CI, the Cargo workspace and builds that work anywhere

**Title:** `M0: Set up CI, the Cargo workspace and builds that work anywhere` · **Labels:** `Plan`, `Low-risk` · **Milestone:** M0 · **Start:** 1 · **Size:** ~7 tasks

**Goal.** Anyone can clone the repository, build and test every part, and every MR runs in GitLab CI: fmt, clippy, tests with PostgreSQL, forge, and the requirement-ID check. The reviewer bot can stop writing "No CI: tests not independently verified".

**Scope.**
- In:
  - `.gitlab-ci.yml`: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` with a PostgreSQL service, `forge fmt --check`, `forge build`, `forge test`; caching.
  - The Cargo workspace of [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout): the root package stays Core-API; empty members `protocol/`, `cli/` (binary `rayshomar-cli`) and `wasm/{signing,dkg,encryption,decryption}` (`rlib` + `cdylib`); shared lints; `rust-toolchain.toml` with the `wasm32-unknown-unknown` target (D-02).
  - Package access per D-02, with the override documented.
  - sqlx migration scaffold: `db/migrations/`, optional `sqlx::migrate!` at start-up, the `.sqlx/` offline workflow and `cargo sqlx prepare --check` in CI.
  - The requirement-ID coverage check (D-01) as a script and CI job.
  - Remove Foundry's `Counter` (contract, script, test); keep `forge-std`.
  - A multi-stage `Dockerfile` that builds the workspace binary, with no baked-in credentials (`DATABASE_URL` at run time); remove `Dockerfile.bak`; a compose file for Core-API plus PostgreSQL for local development (relates to #9).
  - README and CONTRIBUTING: build, test and CI instructions.
- Requirements: none (tooling).
- Out: the TFHE dependency (M1-4), e2e jobs (M5-4), reproducible release builds (M9-1).

**Read first.** [CLAUDE.md](../../CLAUDE.md), [BA-01](../../docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4, [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout), [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving), [db/Design.md §6](../../db/Design.md#6-migrations), the part READMEs.

**Criticality.** Normal. Low-risk: yes, no security property is involved; the CI and `.claude/` files still go to the owner as process files.

**Depends on.** None. Decisions D-01, D-02. **Precondition:** a GitLab runner (Docker executor) that can reach the package mirror; the owner provides it.

**Notes for the planner.** About 7 tasks, hardness 1–2: Sonnet high; `effort:medium` for the `Counter` removal, the Dockerfile and the docs. Pitfalls: Cargo gives the project's `.cargo/config.toml` precedence over `~/.cargo/config.toml`, so the mirror cannot simply be overridden from outside; sqlx 0.9 needs Rust ≥ 1.94; `contracts/.gitmodules` is stale (forge-std is vendored); the old Dockerfile's database credentials remain in git history. When this slice is done, close #9 (Dockerize), as the owner decided on 2026-10-16.

### M1 Protocol crate

#### M1-1 · Implement hashing, encodings and blob references

**Title:** `M1: Implement hashing, encodings and blob references in the protocol crate` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M1 · **Start:** 2 · **Size:** ~6 tasks

**Goal.** One Rust implementation of every domain-tagged hash and canonical encoding of [data formats](../../docs/protocols/data-formats.md), with test vectors that the contracts consume, so every part produces the same bytes.

**Scope.**
- In:
  - keccak helpers and the domain tags of [data formats §3](../../docs/protocols/data-formats.md#3-hashing-and-domain-separation): `register/v1` (`reg_msg`), `ballot/v1` (metadata), `dkg/v1` (`session_id`), `board/v1` (entry hash), `config/v1` (`config_hash`, D-03), `receipt/v1`.
  - The `ElectionConfig` struct shared with the contracts (D-03).
  - `BlobRef` and its hash check (DF-05).
  - Identifiers and JSON conventions of [data formats §5](../../docs/protocols/data-formats.md#5-api-and-identifier-conventions) (D-05: UUID v7; external IDs at most 128 characters).
  - JSON vectors generated independently with Foundry (`cast`), committed for the forge tests and the Rust tests.
- Requirements: DF-05; the message forms behind EL-04 and SM-03 (enforced in M1-3, M1-4 and M3-4).
- Out: leaves and the Merkle tree (M1-3), TFHE objects (M1-4), `replace/v1` and the registration statistics (M8-2).

**Read first.** [Data formats §3–5](../../docs/protocols/data-formats.md#3-hashing-and-domain-separation), [eligibility §2](../../docs/protocols/eligibility.md#2-registration-state-ready), [ballot submission §1](../../docs/protocols/ballot-submission.md#1-the-ballot-payload), [key generation §1](../../docs/protocols/key-generation.md#1-parties-and-parameters), [contracts §2.1](../../contracts/Design.md#21-state), [BA-21](../../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-26](../../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability) point 3.

**Criticality.** Security-critical: a wrong tag or encoding breaks the ballot binding (SM-03) or lets a signature be replayed in another context. Low-risk: no.

**Depends on.** M0-1. Decisions D-03, D-05.

**Notes for the planner.** About 6 tasks: conformance vectors (from Foundry, not from the Rust code), implementation, the shared `ElectionConfig` file, review. Opus throughout (security-critical). Pitfalls: the spec mixes packed concatenation (`‖` in `reg_msg` and `session_id`) with `abi.encode` (metadata, board entries, leaves), so follow each formula exactly; the crate must compile for wasm32 (alloy's primitives and sol-types do); the `ElectionConfig` file lives under `contracts/` and is shared with the human track, so coordinate in the MR.

#### M1-2 · Research a bit-exact cipher tally across machines

**Title:** `M1: Research a bit-exact cipher tally across machines (FEAS-03)` · **Labels:** `Plan` · **Milestone:** M1 · **Start:** 3 · **Size:** ~3 tasks

**Goal.** Evidence on whether TFHE-rs sanitization and summation give identical bytes across CPUs, thread counts and builds, and a recommended canonical computation, so the tally (M1-5, M4-4) and attestation by hash ([BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) can rely on it.

**Scope.**
- In: a determinism harness (sanitize, widen and sum *N* one-hot ballots with a locally generated key); runs that vary SIMD (AVX2, AVX-512, none), thread count, operation order, classic or multi-bit PBS and `set_deterministic_pbs_execution`; byte comparison; a report in `docs/reviews/`; a proposed ADR text for D-26 (operation order, PBS kind, flags, reference backend).
- Requirements: evidence for BT-06.
- Out: the production tally code (M1-5, M4-4); a GPU backend beyond noting the question.

**Read first.** [Review FEAS-03](../../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact), [ballot types §1](../../docs/protocols/ballot-types.md#1-the-ballot-type-framework) (BT-06), [threshold decryption §6](../../docs/protocols/threshold-decryption.md#6-open-questions), [src/Design.md §9](../../src/Design.md#9-compute-and-performance), [TFHE-rs reference pages](../../docs/reference/tfhe-rs/README.md).

**Criticality.** Research; its outcome affects S7. Low-risk: no.

**Depends on.** M0-1. **Precondition:** at least two machines with different CPU features (for example the laptop and the Agent VM).

**Notes for the planner.** About 3 tasks (harness, runs and report, ADR proposal), label `Research`, `model:opus`; this is hardness 5, so the owner may raise the effort for it. Record the exact CPU flags and the TFHE-rs version of every run.

#### M1-3 · Implement credentials, signature verification and the eligibility tree

**Title:** `M1: Implement credentials, signature verification and the eligibility tree` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M1 · **Start:** 4 · **Size:** ~7 tasks

**Goal.** Shared code that builds leaves and OpenZeppelin-compatible Merkle trees and verifies every kind of proof of possession and signature, with vectors the contracts reuse.

**Scope.**
- In:
  - The credential kinds of [eligibility §1](../../docs/protocols/eligibility.md#1-credentials) and the leaf encoding of [eligibility §3](../../docs/protocols/eligibility.md#3-the-eligibility-tree-state-starting).
  - A sorted-pair Merkle tree, proofs and root compatible with `StandardMerkleTree` and `MerkleProof.verify`, with vectors generated by OpenZeppelin's JS library and committed.
  - Signature verification: P-256 raw, P-256 WebAuthn assertions (D-06), secp256k1 address recovery, EIP-191 `personal_sign`; PoP verification over `reg_msg`.
  - The SPK fingerprint format the agent shows (KG-07), defined in rustdoc.
- Requirements: EL-04, EL-05 (verification functions), EL-10.
- Out: storing registrations (M3-4), replacement authorization (M8-2), key generation and signing (M5-1), on-chain checks (M2-3, M2-5).

**Read first.** [Eligibility](../../docs/protocols/eligibility.md), [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes), [BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility), [ballot submission §2.1](../../docs/protocols/ballot-submission.md#21-userop-contents), [wasm/Design.md §4](../../wasm/Design.md#4-module-signing), [contracts §3](../../contracts/Design.md#3-sac-smart-account-contract).

**Criticality.** Security-critical: eligibility (S2) and signature checks. Low-risk: no.

**Depends on.** M1-1. Decision D-06.

**Notes for the planner.** About 7 tasks: two conformance tasks (Merkle vectors; one per signature family group), their implementations, the vector-generation script, review. Pitfalls: Node.js is needed only to regenerate the OpenZeppelin vectors, not in every CI run; match OpenZeppelin's P-256 rules exactly (for example its handling of high-*s* signatures), or Rust and the SAC will disagree on the same signature.

#### M1-4 · Add TFHE parameters, safe serialization and ballot proof verification

**Title:** `M1: Add TFHE parameters, safe serialization and ballot proof verification` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M1 · **Start:** 5 · **Size:** ~6 tasks

**Goal.** The protocol crate wraps TFHE-rs so that every part reads untrusted TFHE data safely and verifies ballot proofs bound to their election and credential.

**Scope.**
- In:
  - `tfhe` 1.8.x with a native feature set and a wasm32 client feature set.
  - The parameter set reused from the legacy code and its `tfhe_params` identifier; `crs_max_bits`.
  - Safe (de)serialization wrappers with a measured size limit per object kind and conformance parameters from the ballot shape; a ban on raw `bincode` (clippy `disallowed-methods` or cargo-deny).
  - `ElectionContext`; `verify_ballot`: hash check, safe deserialization, `verify_and_expand` with the rebuilt metadata, in the sanitizing mode with the casting key; `ZkComputeLoad::Verify`.
  - Test helpers that generate local keys and a CRS, used only in tests.
- Requirements: DF-01–DF-04, BT-09, SM-03, SM-04.
- Out: the encryption API for clients (M4-3), ballot types (M1-5), the DKG (M4-1).

**Read first.** [Data formats §1–2](../../docs/protocols/data-formats.md#2-tfhe-objects), [ballot types §1](../../docs/protocols/ballot-types.md#1-the-ballot-type-framework) (block-aligned entries), [ballot submission §1 and §5](../../docs/protocols/ballot-submission.md#5-verification-and-inclusion), [BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [src/Design.md §9 and §12](../../src/Design.md#12-legacy-prototype-in-src), [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving).

**Criticality.** Security-critical: untrusted deserialization and proof verification. Low-risk: no.

**Depends on.** M1-1.

**Notes for the planner.** About 6 tasks, Opus. Pitfalls: the TFHE-rs WASM API has no homomorphic computation, so split client and server features; `set_server_key` is thread-local; ballot conformance needs the entry shape of a ballot type, so define a shape type here that M1-5 fills; size limits are measured, then recorded in rustdoc ([data formats §2](../../docs/protocols/data-formats.md#2-tfhe-objects)); reuse `verify_and_expand` from legacy commit `14725b4`.

#### M1-5 · Implement the ballot-type framework and single_choice

**Title:** `M1: Implement the ballot-type framework and single_choice` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M1 · **Start:** 6 · **Size:** ~7 tasks

**Goal.** The ballot-type registry and the first complete type, `single_choice/v1`: parameters, `params_hash`, encoding, client validation, the homomorphic validity predicate, sanitization, widening, tally and decoding, all testable with local keys.

**Scope.**
- In: the framework of [ballot types §1](../../docs/protocols/ballot-types.md#1-the-ballot-type-framework) (identifier, parameter schema, canonical parameter encoding and `params_hash` per D-04, `encode`, `validate`, `value_max`, entry shape, `Valid`, sanitization by `select`, widening to *W*, tally, `decode`); the minimum *W* from *N*, `weight_max` and `value_max`; `single_choice/v1` with `allow_blank` and `weighting = none`; the tally in the canonical computation of D-26.
- Requirements: BT-01 (the `params_hash` definition), BT-03, BT-04, BT-06, BT-07, BT-08, BT-13 for `single_choice`; the *W* function behind BT-10 and BT-11.
- Out: `multi_choice`, `score`, `ranked`, weighting and `report_invalid` (M8-1); wiring into Core-API and the clients (M4-3, M4-4, M6-2).

**Read first.** [Ballot types](../../docs/protocols/ballot-types.md), [BA-04](../../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width), review CONS-04, SEC-11 and [FEAS-03](../../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact), the legacy `calc_sum` ([src/Design.md §12](../../src/Design.md#12-legacy-prototype-in-src)).

**Criticality.** Security-critical: S5 (validity without disclosure) and S7 (no overflow). Low-risk: no.

**Depends on.** M1-4; M1-2 for the tally task only. Decisions D-04, D-26.

**Notes for the planner.** About 7 tasks: framework and parameters (`model:opus`), conformance and implementation for the plaintext side (`validate`, `encode`, `value_max`, *W*), conformance and implementation for the homomorphic side (`Valid`, sanitization, tally, with local keys), `decode`. Plan the tally task last, so it can wait for D-26 without blocking the rest.

### M2 Contracts (human track)

#### M2-1 · Research ERC-4337 feasibility on the target chains

**Title:** `M2: Research ERC-4337 feasibility on the target chains (FEAS-05)` · **Labels:** `Plan` · **Milestone:** M2 · **Start:** H1 · **Size:** ~3 tasks

**Goal.** Know, before the SAC and PSC are built, whether target L2s and their bundlers accept what [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) needs, and which EntryPoint version to build on.

**Scope.**
- In: throwaway prototype contracts (outside `contracts/src`): a heavily shared, staked account with 2D nonces; a staked paymaster that reads another contract's storage during validation (STO-033); P-256 checks through RIP-7212 / EIP-7951 and the Solidity fallback; UserOps carrying a ballot-sized payload (sizes from M1-4 if available). Runs against two or three public L2 testnets and two bundler providers. A report in `docs/reviews/` with a recommendation for D-18 and any ADR the results require.
- Requirements: none (research).
- Out: the production contracts (M2-2 on).

**Read first.** [Review FEAS-05](../../docs/reviews/2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [contracts §3–4, §7, §10](../../contracts/Design.md#10-open-questions), [ballot submission §2](../../docs/protocols/ballot-submission.md#2-aided-path-erc-4337).

**Criticality.** Research; a negative result amends BA-13. Low-risk: no.

**Depends on.** M0-1. **Precondition:** testnet accounts, faucet funds and bundler API keys.

**Notes for the planner.** About 3 tasks, label `Research`. The human developer is better placed than a bot (accounts, faucets); a bot doing it runs Opus. If a constraint fails, stop and raise an ADR before M2-5 and M2-7.

#### M2-2 · Set up the contracts and build the BBSC configuration, phases and DKG transcript

**Title:** `M2: Set up the contracts and build the BBSC configuration, phases and DKG transcript` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H2 · **Size:** ~8 tasks

**Goal.** The contracts project has its layout, pinned toolchain and libraries, and a BBSC that is initialized once with its configuration and party list, exposes `configHash()`, records DKG messages per party and the key references, and moves through `Locked`, `Open`, `abort` and `cancel`.

**Scope.**
- In: the layout of [contracts §9](../../contracts/Design.md#9-repository-layout-and-conventions); Solidity and libraries (D-18); NatSpec and `forge doc`; the shared `ElectionConfig` from M1-1 and its vectors; `initialize` without setters, refusing *t* < 2, *q* < 2 (except D-10), and an operator inside the verifier set; `configHash()`; the phase machine of [contracts §2.2](../../contracts/Design.md#22-phases) up to `Open`; `postDkgMessage(leaf, …)` for party-list leaves only; `publishKeys`; `unlock`; `abort`; `cancel`; events for the indexer.
- Requirements: BT-01, SM-01, SM-16, SM-32, TD-02, TD-03 (the on-chain side).
- Out: ballots (M2-3), tally and decryption (M2-4), SAC, PSC and DSC (M2-5 to M2-8). Tests deploy the BBSC directly; the DSC comes in M2-8.

**Read first.** [Contracts §1–2](../../contracts/Design.md#2-bbsc-bulletin-board-smart-contract), [key generation §4](../../docs/protocols/key-generation.md#4-message-transport), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-21](../../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [data formats §3–4](../../docs/protocols/data-formats.md#4-large-data-and-blob-references).

**Criticality.** Security-critical: access control and the immutable record. Low-risk: no.

**Depends on.** M1-1, M0-1. Decisions D-03, D-12, D-18 (Solidity part).

**Notes for the planner.** About 8 tasks: setup (normal), conformance tasks for the developer bot, implementation tasks for the human developer. Pitfalls: no setter may touch the configuration after `initialize`; events must carry the data itself under the `calldata` strategy.

#### M2-3 · Build BBSC ballot submission, statuses and the ballot cap

**Title:** `M2: Build BBSC ballot submission, statuses and the ballot cap` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H3 · **Size:** ~7 tasks

**Goal.** The BBSC accepts ballots from registered SACs and from wallets with a Merkle proof, inside the voting window, under the re-voting policy and the per-leaf cap, and records write-once statuses.

**Scope.**
- In: `submitBallot(leaf, data)` from registered SACs; `submitBallotDirect(weight, proof, data)` against `leaf(voter, EOA, msg.sender, weight)`; refusal of party-list leaves; phase `Open` and `[start, end)`; the cap counting every submission; the `single` and `last_counts` acceptance rules; a payload size limit (provisional, D-16); the `calldata` and `storage` strategies; `postVerification(indices, statuses, witnesses)`, write-once, with the `skipped` witness check; `stop()` and `close()`; per-leaf indices and counters; events.
- Requirements: BS-12–BS-16, BS-22, BS-23, SM-09, SM-35, SM-36.
- Out: SAC validation (M2-5), PSC (M2-7), the eligibility cache (deferred, D-19).

**Read first.** [Ballot submission §2.2, §3, §4, §8](../../docs/protocols/ballot-submission.md#22-what-each-contract-must-check), [contracts §2.3–2.4, §8](../../contracts/Design.md#23-functions), [BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability), [BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [eligibility §3–4](../../docs/protocols/eligibility.md#4-on-chain-checks).

**Criticality.** Security-critical: S2, S3, S6. Low-risk: no.

**Depends on.** M2-2, M1-3 (Merkle vectors). Decision D-16.

**Notes for the planner.** About 7 tasks. Add a `forge snapshot` per storage strategy; it feeds M9-2.

#### M2-4 · Build the BBSC tally, attestations, partial decryptions and result

**Title:** `M2: Build the BBSC tally, attestations, partial decryptions and result` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H4 · **Size:** ~7 tasks

**Goal.** Finishing on chain: `postTally`, the decryption window gated by *q* attestations and `min_counted`, Core's partial first, one partial per party, a result anyone can post once attested, and `fail()` only under the rules of BA-23 and BA-16.

**Scope.**
- In: `postTally` (`Closed → Tallying`, no pending ballot); `attestTally` from the approved verifiers' own accounts (D-17), distinct, *q* of them, opening the window only with at least `min_counted` counted ballots; the attestation, decryption and result deadlines; `postPartialDecryption(leaf, …)` with the operator first, at most one per party, counted by party; `postPartialVerification` (informational); `attestResult`; `postResult` by anyone with *q* result attestations; `fail(reason)` rules including the reasons of D-12.
- Requirements: TD-04, TD-05, TD-11–TD-13, SM-21–SM-23, SM-33, SM-34.
- Out: the verifiers' tools (M5-3, M7-6).

**Read first.** [Threshold decryption §2–4](../../docs/protocols/threshold-decryption.md#3-tally-attestations), [contracts §2.2–2.4](../../contracts/Design.md#22-phases), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results).

**Criticality.** Security-critical: S1 (decryption-oracle gate), S7, S12. Low-risk: no.

**Depends on.** M2-3. Decisions D-12, D-17.

**Notes for the planner.** About 7 tasks.

#### M2-5 · Build the SAC with secp256k1 and raw P-256 signatures

**Title:** `M2: Build the SAC with secp256k1 and raw P-256 signatures` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H5 · **Size:** ~7 tasks

**Goal.** An ERC-4337 account shared by many voters and authorities that accepts a UserOp only with a Merkle proof of the signer's leaf, a valid signature, call data bound to that leaf, and the leaf's nonce key.

**Scope.**
- In: decoding `(role, kind, credential, weight, merkle_proof, sig)`; `roots[bbsc]` registered by the owner (the DSC); the Merkle check; secp256k1 and raw P-256 signatures (precompile with Solidity fallback); call data `execute(BBSC, f(leaf, …))` with `f` = `submitBallot` for voters or an authority function for authorities; nonce key `uint192(keccak256(leaf))`; `execute` only from the EntryPoint, to a registered BBSC, with allowed selectors, never with value; staking; ERC-7562 storage rules.
- Requirements: BS-03–BS-06.
- Out: WebAuthn (M2-6), the PSC (M2-7).

**Read first.** [Contracts §3](../../contracts/Design.md#3-sac-smart-account-contract), [ballot submission §2](../../docs/protocols/ballot-submission.md#2-aided-path-erc-4337), [eligibility §4](../../docs/protocols/eligibility.md#4-on-chain-checks), [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), the M2-1 report.

**Criticality.** Security-critical: S2, signature checks, access control. Low-risk: no.

**Depends on.** M2-3, M2-1, M1-3 (signature vectors). Decision D-18.

**Notes for the planner.** About 7 tasks, hardness 4. Validation must pass a bundler's ERC-7562 simulation; include one in the tests if the chosen tooling offers it.

#### M2-6 · Accept WebAuthn assertions in the SAC

**Title:** `M2: Accept WebAuthn assertions in the SAC` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H6 · **Size:** ~4 tasks

**Goal.** Passkey voters' WebAuthn assertions verify on chain.

**Scope.**
- In: the WebAuthn signature form (authenticator data, client data JSON, *r*, *s*); challenge = `userOpHash`; the flag and type policy of D-06; OpenZeppelin's WebAuthn library; vectors from M1-3; gas with and without the precompile.
- Requirements: BS-04 (WebAuthn form).
- Out: allowed origins (deferred, D-19).

**Read first.** [Contracts §3](../../contracts/Design.md#3-sac-smart-account-contract), [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes), [BA-26](../../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability) point 4.

**Criticality.** Security-critical. Low-risk: no.

**Depends on.** M2-5. Decisions D-06, D-19.

**Notes for the planner.** About 4 tasks.

#### M2-7 · Build the PSC's sponsorship rules and budgets

**Title:** `M2: Build the PSC's sponsorship rules and budgets` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H7 · **Size:** ~7 tasks

**Goal.** A staked paymaster that sponsors only UserOps the BBSC would accept, within per-role allowances and the election's budget.

**Scope.**
- In: `validatePaymasterUserOp`: a known SAC, an active BBSC, BBSC state that allows the call (phase; under `single` no pending or verified ballot of the leaf; an authority partial only after the operator's and once per party), the budget, per-role allowances (voters: the cap; authorities: the backend's message count plus one partial plus the margin of D-16), `validUntil`; `postOp` accounting; per-election budgets set by the DSC; deposit and withdrawal through the DSC; staking.
- Requirements: BS-07–BS-11.
- Out: the DSC (M2-8).

**Read first.** [Contracts §4](../../contracts/Design.md#4-psc-paymaster-smart-contract), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [ballot submission §2.2](../../docs/protocols/ballot-submission.md#22-what-each-contract-must-check), the M2-1 report.

**Criticality.** Security-critical: funds and access control. Low-risk: no.

**Depends on.** M2-4, M2-5, M2-1. Decisions D-16, D-18.

**Notes for the planner.** About 7 tasks, hardness 4. The PSC reads BBSC state during validation, so the BBSC may need small view functions; add them through a task here, with the human developer's agreement.

#### M2-8 · Build the DSC Safe module, deployment scripts and gas snapshots

**Title:** `M2: Build the DSC Safe module, deployment scripts and gas snapshots` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M2 · **Start:** H8 · **Size:** ~7 tasks

**Goal.** A Safe module that lets Core-API's operator deploy and fund election contracts within budgets the owners approved, and scripts that deploy the whole suite to Anvil and to testnets.

**Scope.**
- In: owner-only functions through the Safe (approve a budget, revoke the operator, withdraw, replace the module); operator functions (`deployElection` in one batched transaction: CREATE2 of the BBSC, `initialize`, root registration on a SAC (deploying one if needed), PSC activation with its budget, `depositTo`); CREATE2 address prediction; forge scripts for Anvil (EntryPoint, Safe, DSC) and testnets; gas snapshots per storage strategy; NatSpec and `forge doc`.
- Requirements: none with IDs ([BA-14](../../docs/adr/Base_Architecture.md#ba-14-deployer-contract)).
- Out: Core-API's use of it (M7-3).

**Read first.** [Contracts §5–6](../../contracts/Design.md#5-dsc-deployer-smart-contract), [BA-14](../../docs/adr/Base_Architecture.md#ba-14-deployer-contract).

**Criticality.** Security-critical: funds and operator limits. Low-risk: no.

**Depends on.** M2-2 to M2-7.

**Notes for the planner.** About 7 tasks; scripts and snapshots are `effort:medium`. The suite-wide pre-release review is M9-7.

### M3 Core-API on the DB board

#### M3-1 · Lay Core-API's foundations: configuration, errors, auth and secret backends

**Title:** `M3: Lay Core-API's foundations: configuration, errors, auth and secret backends` · **Labels:** `Plan` · **Milestone:** M3 · **Start:** 7 · **Size:** ~6 tasks

**Goal.** Core-API has typed configuration, structured errors and logs, Bearer authentication for the Main API, and one secret-backend interface (with a development implementation) for the operator signer and the KEK.

**Scope.**
- In: configuration of [src/Design.md §10](../../src/Design.md#10-configuration); the conventions of D-05 (`/v1`, typed errors, `tracing` with request and attempt IDs, no secrets or external IDs in logs); Bearer middleware (constant-time comparison, several tokens, rotation); the module layout of [src/Design.md §3](../../src/Design.md#3-internal-modules); a secret-backend trait with a signer (secp256k1: EIP-191 and raw digests) and KEK wrap/unwrap (AEAD), implemented from environment or file; health and readiness endpoints.
- Requirements: none with IDs ([BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share) point 3, [P1](../../docs/overview.md#10-design-principles) for logs).
- Out: registration tokens (M3-4), bundler API keys (M7-4), Vault and KMS adapters (M9-5).

**Read first.** [src/Design.md §1–4, §8, §10–11](../../src/Design.md#8-keys-and-secrets), [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-27](../../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations) point 5.

**Criticality.** Mixed: authentication and the secret backend are security-critical tasks; configuration, errors and logging are normal. Low-risk: no.

**Depends on.** M0-1. Decision D-05.

**Notes for the planner.** About 6 tasks: configuration, errors and logging (Sonnet); conformance and implementation for authentication and for the secret backend (security-critical); docs (`effort:medium`).

#### M3-2 · Create the Core DB schema

**Title:** `M3: Create the Core DB schema` · **Labels:** `Plan`, `Low-risk` · **Milestone:** M3 · **Start:** 8 · **Size:** ~5 tasks

**Goal.** Migrations create the 19 tables of [db/Design.md](../../db/Design.md), with enums, constraints, indexes and `COMMENT ON`, and builds work offline.

**Scope.**
- In: migrations grouped by area (tenancy and configuration; participants, eligibility and tokens; ballots, contracts and indexer; DKG, keys, tally, partials, result and attestations; outbox, board, audit and WASM); the share in its own schema (D-11); the append-only trigger on `board_entry` (D-08); `COMMENT ON` matching the doc; `.sqlx` offline data; db/Design.md and db/README.md updates.
- Requirements: SM-07 (the schema part; backup configuration is operational).
- Out: repositories (each feature slice adds its queries).

**Read first.** [db/Design.md](../../db/Design.md), [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [P1](../../docs/overview.md#10-design-principles).

**Criticality.** Normal. Low-risk: yes; the planner marks the `core_dsk_share` task `Security-critical`.

**Depends on.** M0-1. Decisions D-08, D-11.

**Notes for the planner.** About 5 tasks, hardness 2 with a complete spec: Sonnet, `effort:medium` where purely mechanical. Pitfalls: the CHECK constraints in the doc (*t* ≥ 2, *q* ≥ 1, byte lengths); no PII columns.

#### M3-3 · Implement the bulletin-board interface and the DB board's log

**Title:** `M3: Implement the bulletin-board interface and the DB board's log` · **Labels:** `Plan` · **Milestone:** M3 · **Start:** 9 · **Size:** ~6 tasks

**Goal.** Core-API reaches the bulletin board through one interface, and in no-chain mode the DB board keeps a hash-chained, signed log of the configuration, DKG messages, keys and phase changes, which clients can read and verify.

**Scope.**
- In: the `BulletinBoard` trait ([src/Design.md §7](../../src/Design.md#7-bulletin-board-abstraction)) with its event stream; `DbBoard` entries per [data formats §6](../../docs/protocols/data-formats.md#6-no-chain-board-entries), signed with the operator signer of M3-1; signed receipts; `initialize` (configuration, party list, root, test-election mark), `postDkgMessage` with signed party submissions (D-08), `publishKeys`, `unlock`, `stop`/`close`, `cancel`/`abort`/`fail`; the board-log read endpoint.
- Requirements: SM-32 (party-list check in no-chain mode).
- Out: ballot, tally and decryption rules (M3-6); `EvmBoard` (M7-2).

**Read first.** [src/Design.md §7](../../src/Design.md#7-bulletin-board-abstraction), [data formats §6](../../docs/protocols/data-formats.md#6-no-chain-board-entries), [BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [contracts §2](../../contracts/Design.md#2-bbsc-bulletin-board-smart-contract).

**Criticality.** Mixed: entry signing and party authentication are security-critical tasks. Low-risk: no.

**Depends on.** M3-1, M3-2, M1-1. Decision D-08.

**Notes for the planner.** About 6 tasks; the trait is hardness 3 (`model:opus`). Design the trait so that the behavior tests of M3-6 can later run against `EvmBoard` on Anvil (M7-2).

#### M3-4 · Manage elections, participants and credential registration

**Title:** `M3: Manage elections, participants and credential registration` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M3 · **Start:** 10 · **Size:** ~9 tasks

**Goal.** The Main API creates and edits `single_choice` elections and their participants by opaque ID and issues one-time registration tokens; participants register a credential with a proof of possession made for the current attempt.

**Scope.**
- In:
  - Organizations; elections created, edited only in Ready, and read, with validation: ballot parameters (M1-5), *t* ≥ 2, *q* ≥ 2 (or 1 with `insecure-dev`, D-10), no operator in the verifier set, deadlines, storage strategy, `single` only (D-07).
  - Opaque external IDs of at most 128 characters.
  - Participants added and removed in Ready, with voter weights.
  - Registration tokens: issued by the Interface, stored as hashes, single use, with expiry.
  - Registration: voters through the Bearer token or a token, authorities only with a token; PoP verified against the current `attempt_no`; credentials unique per election; replacements refused (D-07); registration progress counts.
- Requirements: EL-01–EL-05, SM-01, SM-14, SM-16, SM-19, SM-31, TD-02, TD-03; the validation side of SM-38.
- Out: replacement, `token_only` and statistics (M8-2); exclusion with confirmation (M8-3); the readiness report (M8-5).

**Read first.** [Eligibility §1–2](../../docs/protocols/eligibility.md#2-registration-state-ready), [overview §8.2](../../docs/overview.md#82-ready), [src/Design.md §4–5](../../src/Design.md#5-life-cycle-orchestration), [db/Design.md §4](../../db/Design.md#4-tables) (4.3–4.5, 4.18), [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations).

**Criticality.** Security-critical: eligibility, PoP checks, access control. Low-risk: no.

**Depends on.** M3-1, M3-2, M1-3, M1-5. Decisions D-07, D-10, D-16.

**Notes for the planner.** About 9 tasks: CRUD with Sonnet; configuration guards, tokens and PoP registration as conformance-first pairs.

#### M3-5 · Run the attempt state machine and freeze eligibility at Starting

**Title:** `M3: Run the attempt state machine and freeze eligibility at Starting` · **Labels:** `Plan` · **Milestone:** M3 · **Start:** 11 · **Size:** ~8 tasks

**Goal.** Attempts move through their states on the Interface's requests and on deadlines, each transition atomic and audited. At Starting, Core-API freezes the participants, builds the eligibility tree, computes the tally width and initializes the board.

**Scope.**
- In: start, stop and cancel requests (cancel only in Ready, Starting and InProgress); a start refused while any authority is unregistered (D-07), and a scheduled start that stays in Ready (D-12); each transition one DB transaction with guard, state, `state_transition` row and board operations; the scheduler for start and end times and the deadline schedule with the outcomes of D-12; at Starting: freeze, leaf list, tree and proofs into `eligibility`, *W*, leaf-list publication, board `initialize`; a hook for the DKG step (M4-2); the eligibility-proof endpoint.
- Requirements: BT-10, SM-25 (refusal form), BS-19 and SM-38 (the scheduler's side).
- Out: the DKG (M4-2), the tally (M4-4), new attempts (M8-3), the fee check (M7-3, M9-3), registration statistics (M8-2).

**Read first.** [Overview §8](../../docs/overview.md#8-election-life-cycle), [src/Design.md §5–6](../../src/Design.md#6-background-workers), [BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [eligibility §3](../../docs/protocols/eligibility.md#3-the-eligibility-tree-state-starting), [ballot types §1.2](../../docs/protocols/ballot-types.md#12-widening-and-overflow), [db/Design.md §5](../../db/Design.md#5-data-across-the-life-cycle).

**Criticality.** Mixed: the freeze, the tree and *W* are security-critical tasks; the state machine is hardness 3. Low-risk: no.

**Depends on.** M3-3, M3-4. Decisions D-07, D-12.

**Notes for the planner.** About 8 tasks; state machine and scheduler with `model:opus`.

#### M3-6 · Enforce the BBSC's rules on the DB board

**Title:** `M3: Enforce the BBSC's rules on the DB board` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M3 · **Start:** 12 · **Size:** ~8 tasks

**Goal.** In no-chain mode the DB board enforces every rule the BBSC enforces on chain, and its tests become a shared board conformance suite that later checks the contracts through `EvmBoard`.

**Scope.**
- In: no-chain ballot intake ([ballot submission §7](../../docs/protocols/ballot-submission.md#7-no-chain-mode): SSK signature, Merkle proof, phase and window, cap, `single`, no party-list leaves); write-once statuses; `postTally` with no pending ballot; attestations signed by approved verifiers (D-08), *q* distinct, `min_counted`; Core's partial first, one per party, counted by party; the attested result; the `fail` rules (D-12); a signed receipt per append; the trait-level behavior suite.
- Requirements: BS-13–BS-16, BS-23, SM-21–SM-23, SM-33–SM-36, TD-04, TD-05, TD-11–TD-13.
- Out: ZK proof verification (M4-3; intake checks authentication and rules only), `EvmBoard` (M7-2), `last_counts` (M8-4).

**Read first.** [Ballot submission §2.2, §4, §7](../../docs/protocols/ballot-submission.md#4-re-voting-and-rejections), [threshold decryption §3–4](../../docs/protocols/threshold-decryption.md#4-result-attestation-and-failure), [contracts §2.2–2.4](../../contracts/Design.md#24-invariants), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results).

**Criticality.** Security-critical: no-chain mode itself is for development only ([BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)), but this suite becomes the conformance suite for the production contracts in M7-2. Low-risk: no.

**Depends on.** M3-3, M3-5, M1-3. Decisions D-08, D-12.

**Notes for the planner.** About 8 tasks.

### M4 Crypto in Core

#### M4-1 · Implement the threshold-key interface with the insecure-dev backend

**Title:** `M4: Implement the threshold-key interface with the insecure-dev backend` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M4 · **Start:** 13 · **Size:** ~8 tasks

**Goal.** The `dkg` and `decryption` crates implement the interfaces of [key generation §3](../../docs/protocols/key-generation.md#3-module-interface) and [threshold decryption §1](../../docs/protocols/threshold-decryption.md#1-interface), with the `insecure-dev` backend behind a non-default feature, so every part can run real key-generation and decryption flows.

**Scope.**
- In: a backend trait (`backend_id`, rounds, messages per party); `dkg_init` (round-0 message with an ephemeral HPKE key (D-09) and a signature over the session parameters, `config_hash` and the verifier parameters), `dkg_round`, `dkg_finalize` (sealed $\mathrm{DSK}_k$ per D-14, EK, EvK, CRS, $\mathrm{VK}_k$, transcript hash), `dkg_blame`, `check_public_outputs`; serializable state; `partial_decrypt`, `verify_partial`, `combine`; `insecure-dev` per D-10; encrypted point-to-point payloads; the feature gate and a CI check that default and release builds exclude `insecure-dev`.
- Requirements: KG-09, KG-13, KG-14, TD-01; the message side of KG-08, SM-20 and SM-27. KG-01–KG-05 are deliberately not met by `insecure-dev` ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)).
- Out: the agent loop (M5-2), Core's party (M4-2), the production backend (M9-4), share backups (M8-6).

**Read first.** [Key generation](../../docs/protocols/key-generation.md), [threshold decryption §1](../../docs/protocols/threshold-decryption.md#1-interface), [wasm/Design.md §5, §7](../../wasm/Design.md#5-module-dkg), [BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend), [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-21](../../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters).

**Criticality.** Security-critical: the interface and the release gate. Low-risk: no.

**Depends on.** M1-1, M1-4, M1-5. Decisions D-09, D-10, D-14.

**Notes for the planner.** About 8 tasks, hardness 4. Pitfalls: the crates do no network I/O (wasm/Design.md W2); the interface may need changes once a production backend is known (BA-06), so keep backend specifics out of it.

#### M4-2 · Run the DKG as coordinator and party, and hold Core's key share

**Title:** `M4: Run the DKG as coordinator and party, and hold Core's key share` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M4 · **Start:** 14 · **Size:** ~8 tasks

**Goal.** At Starting, Core-API opens the DKG session on the board, runs its own party, enforces round deadlines, aborts to Failed when the DKG cannot complete, publishes the keys and unlocks. Its share is envelope-encrypted, kept out of backups and destroyed at the end.

**Scope.**
- In: opening the session (`session_id`, backend, parties, *t*, verifiers, *q*, deadlines); Core as party *n*; closing rounds at completion or deadline; `abort(reason)` with blame → Failed; checking messages against board hashes; publishing keys and checking them against its own outputs; `unlock` → InProgress; share storage: envelope encryption with the KEK, separate schema (D-11), at most one share per attempt, destruction at Finished, Cancelled and Failed; the EvK loaded once per attempt for the workers.
- Requirements: KG-10, KG-12, KG-13, SM-02, SM-06–SM-08.
- Out: Finishing (M4-4), the agent (M5-2), EVM transport (M7-3).

**Read first.** [Key generation §4–6](../../docs/protocols/key-generation.md#5-coordination-and-failure), [src/Design.md §5, §8–9](../../src/Design.md#8-keys-and-secrets), [db/Design.md §4](../../db/Design.md#4-tables) (4.9–4.10), [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule).

**Criticality.** Security-critical: key storage (S1 under the production backend). Low-risk: no.

**Depends on.** M4-1, M3-5. Decision D-11.

**Notes for the planner.** About 8 tasks. Until the agent exists, tests run the authorities in process from the `dkg` crate.

#### M4-3 · Encrypt ballots and verify them in Core-API

**Title:** `M4: Encrypt ballots and verify them in Core-API` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M4 · **Start:** 15 · **Size:** ~9 tasks

**Goal.** The `encryption` crate turns choices into a proven ballot bound to the election, and Core-API verifies every ballot and posts write-once statuses within the verification window.

**Scope.**
- In: the `encryption` crate (`rlib`): `check_context`, `validate_choices`, `encrypt_ballot` with `ZkComputeLoad::Verify`, `payload_hash`, the no-chain submission request, `check_inclusion`; Core-API's no-chain intake endpoint with verification before append; the verifier worker (fetch, keccak check, safe deserialization with size and conformance limits, `verify_and_expand` with rebuilt metadata, `postVerification` in batches with `verified` or `rejected(reason)`, all within the verification window); the payload size limit (provisional, D-16); FHE work on a blocking pool with a per-thread `set_server_key`; ballot status by leaf.
- Requirements: BS-01, BS-19, BS-21, BT-02, BT-04, DF-02, DF-03, DF-05, SM-03, SM-04.
- Out: browser bindings (M6-2), EVM intake and the bundler (M7), `skipped` and `last_counts` (M8-4).

**Read first.** [Ballot submission §1, §5–8](../../docs/protocols/ballot-submission.md#5-verification-and-inclusion), [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption), [src/Design.md §6, §9](../../src/Design.md#9-compute-and-performance), [db/Design.md §4](../../db/Design.md#4-tables) (4.8), [BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).

**Criticality.** Security-critical: S4 and untrusted deserialization. Low-risk: no.

**Depends on.** M4-2, M3-6, M1-4, M1-5. Decisions D-07, D-16.

**Notes for the planner.** About 9 tasks. The `encryption` crate must stay wasm32-clean for M6-2.

#### M4-4 · Compute the cipher tally and run Finishing

**Title:** `M4: Compute the cipher tally and run Finishing` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M4 · **Start:** 19 · **Size:** ~7 tasks

**Goal.** After voting, Core-API derives the counted list, computes the sanitized cipher tally deterministically, posts it, waits for the verifiers, posts its own partial first, and posts the attested result, or fails the attempt on a missed deadline.

**Scope.**
- In: the counted-list rule for `single`; the tally worker (sanitize, widen, sum in the canonical computation of D-26); `postTally`; waiting for attestations; Core's partial first when the window opens; `postPartialVerification` (informational); `combine` and `decode` for Core's records; `postResult` once *q* result attestations exist; `fail` at missed deadlines (D-12); share destruction at the terminal state (from M4-2).
- Requirements: BT-06, TD-11 (Core's side), SM-05, SM-08 (trigger).
- Out: verifier commands (M5-3), `report_invalid` (M8-1), the archive (M7-7).

**Read first.** [Threshold decryption §2](../../docs/protocols/threshold-decryption.md#2-flow), [ballot types §1.1–1.2](../../docs/protocols/ballot-types.md#12-widening-and-overflow), [src/Design.md §5–6](../../src/Design.md#5-life-cycle-orchestration), [BA-04](../../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results).

**Criticality.** Security-critical: S7 and the decryption gate. Low-risk: no.

**Depends on.** M4-2, M4-3. Decisions D-12, D-26.

**Notes for the planner.** About 7 tasks.

### M5 CLI and no-chain end to end

#### M5-1 · Build the CLI's foundation, keystore and voter commands

**Title:** `M5: Build the CLI's foundation, keystore and voter commands` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M5 · **Start:** 16 · **Size:** ~8 tasks

**Goal.** `rayshomar-cli` exists with an encrypted keystore. It creates signing keys, registers with a token, votes in no-chain mode and checks a ballot's inclusion.

**Scope.**
- In: the CLI's structure (commands, configuration, output); the `signing` crate (`rlib`: key generation for P-256 and secp256k1, sealing per D-14, `registration_message`, `prove_possession`, signing); the keystore (D-14); commands `keygen`, `register` (with a token; voters may instead output credential and PoP for upload through the Interface, authorities may not), `vote` (no-chain: read the context from the board log, check hashes, encrypt, sign, submit, keep the payload hash, print the receipt), `check-ballot`, `inspect`; a board-client trait (no-chain through Core-API's board log, checking entry hashes and signatures).
- Requirements: BS-02, BS-20 and CO-21, CO-22 (the CLI as a client); EL-02 (key kinds for authorities).
- Out: the agent (M5-2), verifier commands (M5-3), EVM paths (M7-5), WASM bindings (M6-1).

**Read first.** [WASM conventions and signing](../../wasm/Design.md#3-shared-types-and-conventions), [CLI proposed commands](../../cli/Design.md#1-proposed-commands), [eligibility §2](../../docs/protocols/eligibility.md#2-registration-state-ready), [ballot submission §5, §7](../../docs/protocols/ballot-submission.md#7-no-chain-mode), [client obligations §5](../../docs/protocols/client-obligations.md#5-receipts-and-inclusion), [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout).

**Criticality.** Security-critical: key storage and signing. Low-risk: no.

**Depends on.** M4-3, M3-3, M1-3. Decision D-14.

**Notes for the planner.** About 8 tasks; command plumbing with Sonnet, keystore and signing as conformance-first pairs.

#### M5-2 · Implement the key-holder agent: dkg join and decrypt

**Title:** `M5: Implement the key-holder agent: dkg join and decrypt` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M5 · **Start:** 20 · **Size:** ~8 tasks

**Goal.** An authority takes part in the DKG and in decryption from `rayshomar-cli`, with every check of BA-08, BA-21 and BA-22 made against board data it reads itself.

**Scope.**
- In: `dkg join`: read the configuration from the board source the authority chose; check its own SPK in the party list; show all fingerprints and the decoded $\mathcal{P}$ for approval; round 0 signs `config_hash`; rounds with message hash checks; finalize, seal the share in the keystore, check the published outputs; resume after a restart; refuse a backend or digests not in a trusted manifest (D-13; development trust list). `decrypt`: wait for Core's partial; the window, verifier-set, `min_counted`, shape and width checks; `partial_decrypt`; submit.
- Requirements: KG-06–KG-08, KG-10, KG-13, KG-18, TD-06–TD-10, BT-11, BT-12, SM-10, SM-12, SM-13, SM-15, SM-26, SM-27.
- Out: EVM routes with bundler fallbacks (M7-6), share backups (M8-6), the unattended mode (D-19).

**Read first.** [DKG crate](../../wasm/Design.md#5-module-dkg), [decryption crate](../../wasm/Design.md#7-module-decryption), [key-holder agent](../../cli/Design.md#2-key-holder-agent), [key generation §3–6](../../docs/protocols/key-generation.md#4-message-transport), [threshold decryption §3](../../docs/protocols/threshold-decryption.md#3-tally-attestations), [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-21](../../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-24](../../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest).

**Criticality.** Security-critical: the decryption-oracle gate (S1) and parameter approval. Low-risk: no.

**Depends on.** M5-1, M4-1, M4-4. Decisions D-13, D-19.

**Notes for the planner.** About 8 tasks, hardness 4.

#### M5-3 · Implement the verifier and audit commands

**Title:** `M5: Implement the verifier and audit commands` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M5 · **Start:** 21 · **Size:** ~8 tasks

**Goal.** Verifiers re-verify an attempt and attest its tally and result from the CLI, and anyone can audit a finished attempt with `verify`.

**Scope.**
- In: `verify-tally` (re-verify every ballot that can affect the counted list, rebuild the list, check *W*, recompute the tally in the canonical computation, compare list and hash); `attest-tally` (signed with the verifier's key and submitted per D-08 in no-chain mode); `attest-result` (`verify_partial` on every partial, `combine` *t* valid ones, `decode`, attest); `verify` (leaf list → root, statuses against its own verification, counted list, *W*, tally, partials, result; flag `insecure-dev`; check backend and digests against the manifest; re-verify the DKG transcript with the declared backend).
- Requirements: SM-17, SM-18, KG-15–KG-17, BT-11, BT-12, SM-10.
- Out: pinning (M7-7), EVM routes (M7-6).

**Read first.** [Threshold decryption §3–5](../../docs/protocols/threshold-decryption.md#5-public-verification), [CLI proposed commands](../../cli/Design.md#1-proposed-commands), [BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [BA-24](../../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest).

**Criticality.** Security-critical: S7, S8. Low-risk: no.

**Depends on.** M5-1, M4-4. Decisions D-08, D-13, D-26.

**Notes for the planner.** About 8 tasks.

#### M5-4 · Run a complete no-chain election end to end in CI

**Title:** `M5: Run a complete no-chain election end to end in CI` · **Labels:** `Plan`, `Low-risk` · **Milestone:** M5 · **Start:** 23 · **Size:** ~4 tasks

**Goal.** One command runs a complete election (Core-API, two authorities, two verifiers, several voters) in no-chain mode, and CI runs it on a schedule. Demo 1 is reproducible.

**Scope.**
- In: an e2e harness (compose with PostgreSQL and Core-API; scripted CLI parties); scenarios: happy path, cancel, DKG abort, attestation timeout; a browser voter through the demo page (headless), once M6-3 is merged; a scheduled CI job; a how-to; status markers for everything the scenarios prove.
- Requirements: cites the IDs the scenarios exercise; implements none.
- Out: EVM runs (M7-8).

**Read first.** [Overview §8–9](../../docs/overview.md#9-end-to-end-flow-happy-path-aided-mode), [CLI end-to-end testing](../../cli/Design.md#3-end-to-end-testing).

**Criticality.** Normal. Low-risk: yes, tests and tooling only.

**Depends on.** M5-2, M5-3, M6-3.

**Notes for the planner.** About 4 tasks, Sonnet; docs `effort:medium`.

### M6 Browser voting

#### M6-1 · Build the WASM pipeline and the signing module for browsers

**Title:** `M6: Build the WASM pipeline and the signing module for browsers` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M6 · **Start:** 17 · **Size:** ~6 tasks

**Goal.** The `signing` crate builds to WASM with typed bindings, its tests run in a headless browser, and CI produces every module artifact with its SHA-256 digest.

**Scope.**
- In: the thin `wasm-bindgen` layer ([wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving)); the browser `getrandom` backend; stable error codes; `serde-wasm-bindgen` (D-05); `wasm-pack` builds for web and Node.js into `wasm-dist/`; a digests file; a CI job; signing bindings for `local` keys (generate, seal and unseal with a host wrapping key, `registration_message`, `prove_possession`, sign); `wasm-bindgen-test` in a headless browser; `.d.ts` from rustdoc.
- Requirements: none with IDs (groundwork for P4; wasm/Design.md W1–W3).
- Out: passkeys (M8-7), UserOp signing (M7-5), reproducible releases (M9-1).

**Read first.** [wasm/Design.md §1–4, §8, §10](../../wasm/Design.md#4-module-signing), [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes), [BA-25](../../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout).

**Criticality.** Security-critical: keys in the browser. Low-risk: no.

**Depends on.** M5-1. Decision D-05.

**Notes for the planner.** About 6 tasks; the build pipeline is hardness 3 (`model:opus`).

#### M6-2 · Encrypt ballots in the browser

**Title:** `M6: Encrypt ballots in the browser` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M6 · **Start:** 18 · **Size:** ~6 tasks

**Goal.** A browser validates, encrypts and proves a ballot with the `encryption` module, using a thread pool, and Core-API verifies it.

**Scope.**
- In: bindings for `check_context`, `validate_choices`, `encrypt_ballot`, the no-chain submission request and `check_inclusion`; TFHE-rs JS/WASM features; both thread-pool modes (COOP/COEP or `coordinator.js`) with a test page; a cross-implementation test (ballot encrypted in WASM, verified natively by Core-API); a first proof-time measurement on a mid- and a low-end phone (input to BA-09; the full benchmark is M9-2).
- Requirements: BS-01, BT-04, BT-05; CO-01 and CO-04 as a client.
- Out: aided UserOps on chain (M7-5).

**Read first.** [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption), [client obligations §1–2](../../docs/protocols/client-obligations.md#1-hosting-and-loading-modules), [BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [TFHE-rs reference pages](../../docs/reference/tfhe-rs/README.md).

**Criticality.** Security-critical: plaintext choices and proof generation. Low-risk: no.

**Depends on.** M6-1, M4-3.

**Notes for the planner.** About 6 tasks, hardness 4 (TFHE in WASM with threads).

#### M6-3 · Serve the modules from Core-API, pin their digests and ship a demo page

**Title:** `M6: Serve the modules from Core-API, pin their digests and ship a demo page` · **Labels:** `Plan` · **Milestone:** M6 · **Start:** 22 · **Size:** ~6 tasks

**Goal.** Core-API registers module artifacts from a signed manifest, serves them to authenticated Main APIs and records their digests on each attempt's board; a minimal demo page shows browser registration and voting against no-chain Core.

**Scope.**
- In: Core-API's `wasm` module (artifact registry from a signed manifest per D-13 with the development key, serving at the path of D-05 with digests, digests pinned in the board configuration at Starting); the demo page of D-15 with Subresource Integrity, hosting headers, the manifest check and the receipt display; an integration how-to for the Interface team in `wasm/README.md`.
- Requirements: SM-11; CO-01–CO-03 and CO-22 as a client.
- Out: the reproducible release process (M9-1).

**Read first.** [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving), [client obligations §1, §5](../../docs/protocols/client-obligations.md#1-hosting-and-loading-modules), [BA-24](../../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest), [db/Design.md §4](../../db/Design.md#4-tables) (4.15).

**Criticality.** Mixed: manifest verification and pinning are security-critical tasks; serving and the demo page are normal. Low-risk: no.

**Depends on.** M6-2, M3-5. Decisions D-05, D-13, D-15.

**Notes for the planner.** About 6 tasks.

### M7 EVM integration

#### M7-1 · Add contract bindings, chain configuration and the transaction outbox

**Title:** `M7: Add contract bindings, chain configuration and the transaction outbox` · **Labels:** `Plan` · **Milestone:** M7 · **Start:** after Demo 1 · **Size:** ~6 tasks

**Goal.** Core-API sends operator transactions reliably on any configured EVM chain.

**Scope.**
- In: alloy bindings generated from the contracts' ABIs; `CHAINS` configuration (RPC and NaaS URLs, bundlers, EntryPoint, confirmations, operator key reference, public or permissioned, forced-inclusion delay); the operator signer through the secret backend; the outbox sender (`chain_tx`: nonces per chain and account, gas estimation and bumping, receipts, retries, provider failover).
- Requirements: the configuration side of SM-38 and SM-39.
- Out: board operations (M7-2), deployment (M7-3).

**Read first.** [src/Design.md §3, §6, §10](../../src/Design.md#6-background-workers), [db/Design.md §4](../../db/Design.md#4-tables) (4.12), [BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust).

**Criticality.** Mixed: operator-key use is a security-critical task. Low-risk: no.

**Depends on.** M2-8, M3-1, M3-2.

**Notes for the planner.** About 6 tasks, hardness 3.

#### M7-2 · Implement the EVM board and the chain indexer

**Title:** `M7: Implement the EVM board and the chain indexer` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M7 · **Size:** ~8 tasks

**Goal.** The bulletin-board interface runs on the BBSC: logical operations become contract calls through the outbox, and an indexer mirrors board events into the DB with confirmations and reorg handling, for every storage strategy.

**Scope.**
- In: `EvmBoard`; the indexer (a cursor per contract, confirmations per chain, reorg detection and rollback, mirror tables); reading ballot bytes from calldata events or storage with the hash check before use; the M3-6 behavior suite run against Anvil-deployed contracts.
- Requirements: DF-05 (applied); through the suite, the on-chain side of BS-13–BS-16, BS-23, SM-21–SM-23, SM-32–SM-36, TD-04, TD-05, TD-11–TD-13.
- Out: deployment and transitions (M7-3).

**Read first.** [src/Design.md §6–7](../../src/Design.md#7-bulletin-board-abstraction), [data formats §4](../../docs/protocols/data-formats.md#4-large-data-and-blob-references), [BA-02](../../docs/adr/Base_Architecture.md#ba-02-design-principles) (P2), [BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability).

**Criticality.** Security-critical: it is the second implementation checked by the board suite, and it reads untrusted chain data. Low-risk: no.

**Depends on.** M7-1, M3-6, M2-8.

**Notes for the planner.** About 8 tasks, hardness 3–4.

#### M7-3 · Deploy and run elections on an EVM chain

**Title:** `M7: Deploy and run elections on an EVM chain` · **Labels:** `Plan` · **Milestone:** M7 · **Size:** ~8 tasks

**Goal.** Core-API runs an attempt on an EVM chain: deployment through the DSC at Starting, the DKG on the BBSC, unlock, and every later transition; deadlines and labels follow the chain.

**Scope.**
- In: the provisional fee check against the DSC balance and the approved budget (D-23), with the funds timeout back to Ready; `deployElection` through the DSC (CREATE2 address first, for `session_id` and metadata); SAC root and PSC budget; Core's DKG messages from the operator; `publishKeys`; `unlock`; on-chain transitions; the deadline lower bound per chain; the permissioned-chain label in configuration and API; registering a DSC (`deployer`).
- Requirements: SM-38, SM-39.
- Out: the bundler endpoint (M7-4), the final fee formula (M9-3).

**Read first.** [Overview §8.3](../../docs/overview.md#83-starting), [contracts §5–7](../../contracts/Design.md#6-deployment-at-starting), [BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-14](../../docs/adr/Base_Architecture.md#ba-14-deployer-contract), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-17](../../docs/adr/Base_Architecture.md#ba-17-readiness-report).

**Criticality.** Mixed: the deadline and label checks are security-critical tasks. Low-risk: no.

**Depends on.** M7-2. Decision D-23.

**Notes for the planner.** About 8 tasks, hardness 3.

#### M7-4 · Run Core-API's bundler endpoint with API keys and signed receipts

**Title:** `M7: Run Core-API's bundler endpoint with API keys and signed receipts` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M7 · **Size:** ~7 tasks

**Goal.** Aided voters submit UserOps through Core-API, which checks their API key, pre-verifies the ballot, stages it, returns a signed receipt and forwards it to NaaS bundlers.

**Scope.**
- In: API keys (issued through the Main API, scoped to attempt and credential, short-lived, stored as hashes, revoked at the terminal state); the ERC-4337 JSON-RPC methods the clients need; pre-verification (reusing M4-3); staging before forwarding; receipts signed with `rayshomar/receipt/v1`; forwarding with failover; rate limits per key and leaf; no client IP addresses in logs and short log retention (D-25).
- Requirements: SM-28.
- Out: client-side use of receipts (M7-5).

**Read first.** [Ballot submission §2, §6](../../docs/protocols/ballot-submission.md#23-bundler-api-keys), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-26](../../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [BA-27](../../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations), [db/Design.md §4](../../db/Design.md#4-tables) (4.8, 4.14).

**Criticality.** Security-critical: access control and receipts (S14). Low-risk: no.

**Depends on.** M7-3, M4-3. Decision D-25.

**Notes for the planner.** About 7 tasks.

#### M7-5 · Add on-chain voting paths to the CLI and the browser modules

**Title:** `M7: Add on-chain voting paths to the CLI and the browser modules` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M7 · **Size:** ~8 tasks

**Goal.** Voters vote on chain from the CLI (aided and self-pay) and from the browser (aided), keep their receipts and check inclusion through an RPC endpoint they choose.

**Scope.**
- In: the EVM board client (RPC of the user's choice); `vote --rpc --bbsc` aided (API key, UserOp with nonce key `H(leaf)`, sign, send to Core-API's endpoint or another bundler) and self-pay (`submitBallotDirect` from a local wallet key); `check-ballot` with the receipt's signature check and "missing despite a receipt"; WASM bindings `ballot_call`, `build_user_op`, `user_op_hash`, `sign_user_op`, `sac_signature`; the demo page's aided path.
- Requirements: BS-02, BS-20, SM-29, SM-30; CO-11, CO-13, CO-18–CO-22 as clients.
- Out: key holders and verifiers (M7-6), passkeys (M8-7).

**Read first.** [Ballot submission §2–3, §5](../../docs/protocols/ballot-submission.md#3-self-pay-path), [signing crate](../../wasm/Design.md#4-module-signing), [encryption crate](../../wasm/Design.md#6-module-encryption), [CLI proposed commands](../../cli/Design.md#1-proposed-commands), [client obligations §4–5](../../docs/protocols/client-obligations.md#4-submission-paths).

**Criticality.** Security-critical: signing and receipt checks. Low-risk: no.

**Depends on.** M7-4, M6-3.

**Notes for the planner.** About 8 tasks.

#### M7-6 · Give key holders and verifiers their own on-chain routes

**Title:** `M7: Give key holders and verifiers their own on-chain routes` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M7 · **Size:** ~6 tasks

**Goal.** Authorities and verifiers act on chain through RPC endpoints and bundlers they choose, with fallbacks, never only through Core-API.

**Scope.**
- In: the agent's authority UserOps (`postDkgMessage`, `postPartialDecryption`, with the leaf) through configured bundlers with fallback and resubmission, reading through its own RPC endpoint; verifiers' attestations from their own accounts (D-17) through their RPC endpoint; route configuration in the CLI.
- Requirements: KG-11, TD-14, SM-37; CO-28–CO-30.
- Out: pinning (M7-7).

**Read first.** [Key generation §4](../../docs/protocols/key-generation.md#4-message-transport), [threshold decryption §4](../../docs/protocols/threshold-decryption.md#4-result-attestation-and-failure), [client obligations §7](../../docs/protocols/client-obligations.md#7-third-party-key-holder-agents-and-verifier-tools), [BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) point 5.

**Criticality.** Security-critical: S12 and T24/T32 depend on independent routes. Low-risk: no.

**Depends on.** M7-5, M5-2, M5-3. Decision D-17.

**Notes for the planner.** About 6 tasks.

#### M7-7 · Store large objects on IPFS, pin them and archive attempts

**Title:** `M7: Store large objects on IPFS, pin them and archive attempts` · **Labels:** `Plan` · **Milestone:** M7 · **Size:** ~6 tasks

**Goal.** Under the `offchain` strategy, producers upload large public objects to IPFS, every consumer checks hash and availability, Core-API and verifiers pin them, and each attempt is archived at its end.

**Scope.**
- In: an IPFS client (upload, fetch, pin); off-chain BlobRefs; the availability rules (a missing DKG message, keys that block `unlock`, a tally or partial that is not attested); Core-API's pinner worker; pinning by default in `attest-tally` and `attest-result`, opt-in in `verify`; the attempt archive (D-24) at terminal states and its endpoint.
- Requirements: DF-05, DF-06; CO-31.
- Out: choosing pinning services (operations).

**Read first.** [BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability), [data formats §4](../../docs/protocols/data-formats.md#4-large-data-and-blob-references), [src/Design.md §6](../../src/Design.md#6-background-workers).

**Criticality.** Mixed: the hash and availability checks are security-critical tasks. Low-risk: no.

**Depends on.** M7-3, M5-3. Decision D-24.

**Notes for the planner.** About 6 tasks.

#### M7-8 · Run elections on Anvil and on a public L2 testnet

**Title:** `M7: Run elections on Anvil and on a public L2 testnet` · **Labels:** `Plan`, `Low-risk` · **Milestone:** M7 · **Size:** ~5 tasks

**Goal.** The e2e scenarios run on Anvil in CI and once on a public L2 testnet. Demo 2.

**Scope.**
- In: an Anvil harness (EntryPoint, Safe, DSC, a local bundler, the P-256 precompile); the M5-4 scenarios on chain (aided and self-pay voters, authorities through the SAC, verifiers from their own accounts); one testnet run with a written report (gas, timings, bundler behavior, inputs for the forced-inclusion measurements of M9-2); status markers.
- Requirements: cites the IDs exercised; implements none.
- Out: benchmarks (M9-2).

**Read first.** [Contracts §7](../../contracts/Design.md#7-deployment-targets), [overview §9](../../docs/overview.md#9-end-to-end-flow-happy-path-aided-mode), the M2-1 report.

**Criticality.** Normal. Low-risk: yes, tests and tooling only.

**Depends on.** M7-5, M7-6, M7-7. **Precondition:** testnet funds and bundler access.

**Notes for the planner.** About 5 tasks, `model:opus` for the harness (hardness 3).

### M8 v1 features

#### M8-1 · Complete the v1 ballot types

**Title:** `M8: Complete the v1 ballot types` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Start:** first after Demo 1 · **Size:** ~9 tasks

**Goal.** Every v1 ballot type and option works in every part: `multi_choice` (with `weighting` `none`, `scale` and `budget`), `score`, positional `ranked`, `weighting = scale` for all types, and `report_invalid`.

**Scope.**
- In: the types of [ballot types §2](../../docs/protocols/ballot-types.md#2-catalog) in the protocol crate (encode, validate, `value_max`, `Valid`, tally, decode), Core-API's configuration and tally, CLI decoding, browser validation; the invalid-count entry; the legacy type mapping.
- Requirements: BT-03–BT-08 and BT-13 for each type; BA-04 point 5.
- Out: elimination methods (after v1, [BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).

**Read first.** [Ballot types](../../docs/protocols/ballot-types.md), [BA-04](../../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-27](../../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations) point 4.

**Criticality.** Security-critical: S5, S7. Low-risk: no.

**Depends on.** M1-5, M4-4, M6-2. Decision D-04.

**Notes for the planner.** About 9 tasks: one conformance and one implementation task per type, plus `report_invalid`. `budget` needs the weight bound on every entry (BT-08).

#### M8-2 · Protect registration: replacement, token-only mode and statistics

**Title:** `M8: Protect registration: replacement, token-only mode and statistics` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Size:** ~8 tasks

**Goal.** Registered credentials can be replaced only with authorization, organizers can run token-only elections, and Starting publishes the registration statistics.

**Scope.**
- In: authenticated replacement (signature by the current credential per D-20, or a fresh token); `token_only` with tokens encrypted to the organizer's key (D-22); `registered_via` tracking; registration statistics (D-21) published with the leaf list.
- Requirements: EL-06, SM-24; BA-18 points 3–5.
- Out: exclusions and new attempts (M8-3).

**Read first.** [Eligibility §2–3](../../docs/protocols/eligibility.md#2-registration-state-ready), [BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility), [security model §4](../../docs/security-model.md#4-threats-and-mitigations) (T6, T23).

**Criticality.** Security-critical: eligibility (S2) and T6. Low-risk: no.

**Depends on.** M3-5, M1-3. Decisions D-20, D-21, D-22.

**Notes for the planner.** About 8 tasks.

#### M8-3 · Exclude missing authorities with confirmation and open new attempts

**Title:** `M8: Exclude missing authorities with confirmation and open new attempts` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Size:** ~6 tasks

**Goal.** A start with missing authorities reports the resulting *n*, *t* and collusion bound and proceeds only on the Interface's explicit confirmation; after Cancelled or Failed, the Interface opens a new attempt that keeps or resets registrations.

**Scope.**
- In: the refusal report and the confirmation request; the confirmation in the audit trail and the statistics; refusing *t* > *n* after exclusion; new attempts with carry-over or reset, keeping each PoP's attempt number.
- Requirements: SM-25; BA-19 points 3 and 5.
- Out: —

**Read first.** [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [overview §8.2](../../docs/overview.md#82-ready), [db/Design.md §4](../../db/Design.md#4-tables) (4.4–4.5).

**Criticality.** Security-critical: the set of key holders (S1, S15). Low-risk: no.

**Depends on.** M8-2. Decision D-12.

**Notes for the planner.** About 6 tasks.

#### M8-4 · Support re-voting with last_counts

**Title:** `M8: Support re-voting with last_counts` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Size:** ~5 tasks

**Goal.** Elections with `last_counts` work end to end: newest-first verification, `skipped` statuses with witnesses, and one counted-list rule shared by Core-API, the DB board and the verifiers.

**Scope.**
- In: Core-API's verifier order and `skipped` witnesses; the DB board's `last_counts` acceptance and witness checks; the counted-list rule in Core-API and the CLI; an e2e scenario.
- Requirements: BS-16 (`last_counts`), SM-36 (`skipped`); BA-20 points 4–6.
- Out: the BBSC side (already in M2-3).

**Read first.** [BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [ballot submission §4–5](../../docs/protocols/ballot-submission.md#4-re-voting-and-rejections), [threshold decryption §3](../../docs/protocols/threshold-decryption.md#3-tally-attestations).

**Criticality.** Security-critical: S3. Low-risk: no.

**Depends on.** M4-4, M5-3.

**Notes for the planner.** About 5 tasks.

#### M8-5 · Report readiness and serve election data

**Title:** `M8: Report readiness and serve election data` · **Labels:** `Plan`, `Low-risk` · **Milestone:** M8 · **Size:** ~5 tasks

**Goal.** During Ready, Core-API reports what would block a start and what needs attention, and the Interface, verifiers and auditors can read every election's cached data through the API.

**Scope.**
- In: the readiness report of [BA-17](../../docs/adr/Base_Architecture.md#ba-17-readiness-report) (blocking checks and warnings; the fee check uses D-23 until M9-3); the election-data group of [src/Design.md §4](../../src/Design.md#4-api-surface-groups-only) (configuration with the label, counts, verification progress, results); the effective mapping retention.
- Requirements: none with IDs (BA-17, BA-19 point 6).
- Out: the organizer guide (written with the Interface team once values are known).

**Read first.** [BA-17](../../docs/adr/Base_Architecture.md#ba-17-readiness-report), [overview §8.2](../../docs/overview.md#82-ready), [src/Design.md §4](../../src/Design.md#4-api-surface-groups-only).

**Criticality.** Normal. Low-risk: yes, read-only reporting.

**Depends on.** M3-5, M7-3. Decision D-23.

**Notes for the planner.** About 5 tasks, Sonnet.

#### M8-6 · Clean up after attempts and back up key shares

**Title:** `M8: Clean up after attempts and back up key shares` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Size:** ~6 tasks

**Goal.** Core-API erases what it must when it must, and authorities can back up and restore their share safely.

**Scope.**
- In: the cleanup worker (identity-mapping erasure after `mapping_retention_days`, token and API-key expiry, cached-payload purging); the agent's passphrase-encrypted backup export and import (D-14), bound to `session_id` and party index, with a reminder to delete it at the attempt's end.
- Requirements: BA-19 point 6; BA-08 point 8 (no requirement IDs; T13, T20).
- Out: —

**Read first.** [BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [key generation §6](../../docs/protocols/key-generation.md#6-storing-dsk-shares), [db/Design.md §5](../../db/Design.md#5-data-across-the-life-cycle).

**Criticality.** Security-critical: share backups. Low-risk: no.

**Depends on.** M5-2, M3-5. Decisions D-14, D-25.

**Notes for the planner.** About 6 tasks.

#### M8-7 · Support passkeys

**Title:** `M8: Support passkeys` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M8 · **Size:** ~5 tasks

**Goal.** Voters register and vote with a WebAuthn passkey, in no-chain mode and on chain.

**Scope.**
- In: the `webauthn` signing backend in the browser (`spk_from_webauthn`, `pop_from_webauthn`, `signature_from_webauthn`); WebAuthn PoPs and ballot signatures in Core-API's registration and no-chain intake (verification from M1-3); aided UserOps with WebAuthn (SAC from M2-6); the demo page with passkeys; the passkey-binding note for clients (CO-10).
- Requirements: CO-10 (guidance); BA-12, BA-26 point 4.
- Out: allowed origins (deferred, D-19).

**Read first.** [wasm/Design.md §4](../../wasm/Design.md#4-module-signing), [eligibility §1](../../docs/protocols/eligibility.md#1-credentials), [BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes), [BA-26](../../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [BA-27](../../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations) point 1.

**Criticality.** Security-critical: signatures. Low-risk: no.

**Depends on.** M6-1, M7-5, M2-6. Decisions D-06, D-19.

**Notes for the planner.** About 5 tasks.

### M9 Release and hardening

#### M9-1 · Build releases reproducibly and sign release manifests

**Title:** `M9: Build releases reproducibly and sign release manifests` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M9 · **Size:** ~6 tasks

**Goal.** Every release is rebuilt bit for bit in a pinned toolchain image and comes with a manifest signed by *k* of *m* maintainers, which Core-API and the CLI trust.

**Scope.**
- In: the pinned toolchain image; reproducible WASM and CLI builds with a rebuild-and-compare job; the manifest generator and signing tool (D-13); release trust lists in Core-API and the CLI; a release pipeline that checks `insecure-dev` is absent; a release how-to.
- Requirements: KG-14 (release side), SM-11, SM-12; BA-24.
- Out: who signs (governance ❓).

**Read first.** [BA-24](../../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest), [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving), [data formats §3](../../docs/protocols/data-formats.md#3-hashing-and-domain-separation).

**Criticality.** Security-critical: S9. Low-risk: no.

**Depends on.** M6-3, M5-2. Decision D-13.

**Notes for the planner.** About 6 tasks, hardness 3–4.

#### M9-2 · Benchmark the v1 targets and propose their values

**Title:** `M9: Benchmark the v1 targets and propose their values` · **Labels:** `Plan` · **Milestone:** M9 · **Size:** ~6 tasks

**Goal.** Measured numbers behind every value BA-09 and BA-16 leave open, and proposed values for the owner.

**Scope.**
- In: proof time with downloads on reference phones; re-verification and tally throughput on reference hardware; sanitization cost per ballot type; both `ZkComputeLoad` settings; gas per storage strategy and signature kind; SAC batch size; forced-inclusion delay and timestamp drift per supported chain. Output: reports and proposed values for D-29 and inputs for D-30.
- Requirements: none (BA-09, BA-16).
- Out: deciding the values (the owner, by ADR).

**Read first.** [BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [BA-16](../../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) point 6, review FEAS-04 and FEAS-05.

**Criticality.** Research. Low-risk: no.

**Depends on.** M7-8, M8-1. **Precondition:** reference phones and hardware.

**Notes for the planner.** About 6 tasks, label `Research`, `model:opus`.

#### M9-3 · Estimate election fees

**Title:** `M9: Estimate election fees` · **Labels:** `Plan` · **Milestone:** M9 · **Size:** ~4 tasks

**Goal.** Core-API estimates an election's fees with the agreed formula, throughout Ready and at Starting.

**Scope.**
- In: the formula of D-30 replacing the provisional one; the readiness report's budget check; the Starting fee check and funds timeout.
- Requirements: none with IDs (overview §8.3, BA-17).
- Out: —

**Read first.** [Overview §8.3](../../docs/overview.md#83-starting), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) point 7, [BA-17](../../docs/adr/Base_Architecture.md#ba-17-readiness-report), the M9-2 reports.

**Criticality.** Normal. Low-risk: no.

**Depends on.** M9-2, M7-3. Decision D-30.

**Notes for the planner.** About 4 tasks.

#### M9-4 · Evaluate production threshold backends

**Title:** `M9: Evaluate production threshold backends` · **Labels:** `Plan` · **Milestone:** M9 · **Size:** ~4 tasks

**Goal.** A report on the production backend candidates, ready for the owner to choose (D-31).

**Scope.**
- In: Zama's Threshold KMS (commercial license, fit with the *n*/*t* model and Core as one party, CRS ceremony, proofs of partial decryption, dropouts); an own implementation from the literature (for example ePrint 2025/699); the effort to implement each behind the M4-1 interface; a proposed ADR text.
- Requirements: KG-01–KG-05, TD-01 (evaluated against).
- Out: implementing the backend (a later milestone); the TFHE-rs patent license (FEAS-01), which is the owner's business task.

**Read first.** [BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend), [key generation §7–8](../../docs/protocols/key-generation.md#7-backends), [threshold decryption §6](../../docs/protocols/threshold-decryption.md#6-open-questions), review SEC-07 and FEAS-01.

**Criticality.** Research. Low-risk: no.

**Depends on.** M4-1.

**Notes for the planner.** About 4 tasks, label `Research`, `model:opus`; this is hardness 5, so the owner may raise the effort. Long lead time: may start as soon as capacity allows.

#### M9-5 · Add production secret backends

**Title:** `M9: Add production secret backends` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M9 · **Size:** ~5 tasks

**Goal.** Core-API keeps its KEK and operator keys in the production secret stores its deployments use.

**Scope.**
- In: adapters chosen in D-28 (for example Vault, a cloud KMS, PKCS#11 HSMs) behind the M3-1 interface; configuration and operations docs.
- Requirements: SM-06 (production side); BA-07 point 3.
- Out: —

**Read first.** [BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [src/Design.md §8](../../src/Design.md#8-keys-and-secrets).

**Criticality.** Security-critical: key storage. Low-risk: no.

**Depends on.** M3-1, M4-2. Decision D-28.

**Notes for the planner.** About 5 tasks.

#### M9-6 · Publish the client conformance suite

**Title:** `M9: Publish the client conformance suite` · **Labels:** `Plan` · **Milestone:** M9 · **Size:** ~4 tasks

**Goal.** Third-party clients and the Interface can check themselves against Core's obligations with an open suite.

**Scope.**
- In: encoding and validation vectors per ballot type; Subresource Integrity and manifest checks; the receipt format; a runner; the location of D-27; docs for clients.
- Requirements: CO-32, CO-33 (enables them); BA-26 point 5.
- Out: certifying clients (Core does not gatekeep).

**Read first.** [Client obligations](../../docs/protocols/client-obligations.md), [BA-26](../../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability).

**Criticality.** Normal. Low-risk: no.

**Depends on.** M8-1, M7-5, M9-1. Decision D-27.

**Notes for the planner.** About 4 tasks.

#### M9-7 · Review the security of contracts, crypto and clients before v1

**Title:** `M9: Review the security of contracts, crypto and clients before v1` · **Labels:** `Plan`, `Security-critical` · **Milestone:** M9 · **Size:** ~4 tasks

**Goal.** Independent reviews of everything that ships, before v1.

**Scope.**
- In: fresh sessions at the highest effort reviewing the contract suite, the protocol crate and Core-API's crypto paths, the WASM modules, and the agent; reports in `docs/reviews/`; findings as `Bug` or `Security` issues.
- Requirements: the whole security model.
- Out: fixes (separate issues).

**Read first.** [Security model](../../docs/security-model.md), [the 2026-10-11 review](../../docs/reviews/2026-10-11-security-ux-review.md) for the format.

**Criticality.** Security-critical. Low-risk: no.

**Depends on.** All other v1 planning issues.

**Notes for the planner.** About 4 tasks, label `Research`, `model:opus`; the owner sets the effort (xhigh–max) per review.

## 7. Existing GitLab items

Approved by the owner on 2026-10-16 and carried out the same day: #14 closed with a note; notes posted on #9 and #12.

| Item | Proposal |
|---|---|
| #14 requirement IDs (Plan, open) | Its tasks #15–#18 are closed; close it. |
| #9 Dockerize (open) | M0-1 delivers a working Dockerfile and a compose file for local development; close #9 when M0-1 merges, unless you want an all-in-one image as well. |
| #12 Simple Voting Smart Contract (assigned to Ilia, due 2026-10-23) | An onboarding exercise outside the roadmap. Keep its contract out of `contracts/src` (own branch or folder), so it doesn't collide with M0-1's `Counter` removal and M2's layout. |
| #2 Rayshomar Paper | Unrelated to the roadmap; unchanged. |
| Group milestone "Rayshomar: Revive" (due 2026-12-04) | Stays the umbrella target for Demo 1; M0–M6 are its project milestones. |

## 8. After v1 (not planned here)

The production threshold backend's implementation (after D-31); Core-API's own bundler; the Benaloh challenge (S11); pairwise and Condorcet ballot types; coercion-resistant credentials; post-quantum DKG payloads (T33); succinct on-chain verification; backup credentials per leaf; allowed origins, the eligibility cache and the other deferrals of D-19; the organizer guide (BA-17, with the Interface team).

## 9. Creating the GitLab items

Owner's choice (2026-10-16), carried out only after the draft is approved:

1. The owner creates the 10 project milestones by hand (the GitLab MCP connection has no milestone tool), named exactly as in §2: `M0 Foundations`, `M1 Protocol crate`, `M2 Contracts`, `M3 Core-API on the DB board`, `M4 Crypto in Core`, `M5 CLI and no-chain end to end`, `M6 Browser voting`, `M7 EVM integration`, `M8 v1 features`, `M9 Release and hardening`.
2. An assistant session creates **all 53 planning issues** through the owner's GitLab MCP connection, in the order of §6, with their labels (`Plan`, `Low-risk`, `Security-critical`) and milestone, unassigned. Bodies use the template's `##` headings, and links point to `main` on GitLab.
3. A second pass replaces the draft IDs in each "Depends on" with issue numbers.
4. Nothing else changes in GitLab (the §7 proposals wait for the owner).

**Done on 2026-10-16:** the owner created the milestones; the 53 issues were created as #19–#71, in this order, with their labels and milestones, unassigned. The issue numbers were predicted and checked on each creation, so the bodies cite them directly ("M1-1 (#20)") and no second pass was needed. Each body carries the one-line summary of every decision it cites and the notes of §5, because this draft is not on `main`.

## 10. GitLab issue numbers

| Roadmap ID | Issue | Labels | Roadmap ID | Issue | Labels |
|---|---|---|---|---|---|
| M0-1 | [#19](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/19) | `Low-risk` | M5-4 | [#46](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/46) | `Low-risk` |
| M1-1 | [#20](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/20) | `Security-critical` | M6-1 | [#47](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/47) | `Security-critical` |
| M1-2 | [#21](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/21) | — | M6-2 | [#48](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/48) | `Security-critical` |
| M1-3 | [#22](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/22) | `Security-critical` | M6-3 | [#49](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/49) | — |
| M1-4 | [#23](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/23) | `Security-critical` | M7-1 | [#50](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/50) | — |
| M1-5 | [#24](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/24) | `Security-critical` | M7-2 | [#51](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/51) | `Security-critical` |
| M2-1 | [#25](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/25) | — | M7-3 | [#52](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/52) | — |
| M2-2 | [#26](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/26) | `Security-critical` | M7-4 | [#53](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/53) | `Security-critical` |
| M2-3 | [#27](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/27) | `Security-critical` | M7-5 | [#54](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/54) | `Security-critical` |
| M2-4 | [#28](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/28) | `Security-critical` | M7-6 | [#55](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/55) | `Security-critical` |
| M2-5 | [#29](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/29) | `Security-critical` | M7-7 | [#56](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/56) | — |
| M2-6 | [#30](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/30) | `Security-critical` | M7-8 | [#57](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/57) | `Low-risk` |
| M2-7 | [#31](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/31) | `Security-critical` | M8-1 | [#58](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/58) | `Security-critical` |
| M2-8 | [#32](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/32) | `Security-critical` | M8-2 | [#59](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/59) | `Security-critical` |
| M3-1 | [#33](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/33) | — | M8-3 | [#60](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/60) | `Security-critical` |
| M3-2 | [#34](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/34) | `Low-risk` | M8-4 | [#61](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/61) | `Security-critical` |
| M3-3 | [#35](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/35) | — | M8-5 | [#62](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/62) | `Low-risk` |
| M3-4 | [#36](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/36) | `Security-critical` | M8-6 | [#63](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/63) | `Security-critical` |
| M3-5 | [#37](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/37) | — | M8-7 | [#64](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/64) | `Security-critical` |
| M3-6 | [#38](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/38) | `Security-critical` | M9-1 | [#65](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/65) | `Security-critical` |
| M4-1 | [#39](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/39) | `Security-critical` | M9-2 | [#66](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/66) | — |
| M4-2 | [#40](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/40) | `Security-critical` | M9-3 | [#67](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/67) | — |
| M4-3 | [#41](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/41) | `Security-critical` | M9-4 | [#68](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/68) | — |
| M4-4 | [#42](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/42) | `Security-critical` | M9-5 | [#69](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/69) | `Security-critical` |
| M5-1 | [#43](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/43) | `Security-critical` | M9-6 | [#70](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/70) | — |
| M5-2 | [#44](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/44) | `Security-critical` | M9-7 | [#71](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/71) | `Security-critical` |
| M5-3 | [#45](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/45) | `Security-critical` | | | |
