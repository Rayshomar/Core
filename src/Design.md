# Core-API — Design

> **Status:** 📐 Designed. The code currently in `src/` is a **legacy prototype** (§12) that will be replaced. · **Scope:** the Core-API service: its role, internal structure and relationships · **Last updated:** 2026-10-12
>
> Read [docs/overview.md](../docs/overview.md) first. Endpoint-level reference is the Swagger UI served at `/docs` (generated from utoipa annotations). This document does not repeat it.

Core-API is the Rust (axum) service at the center of Rayshomar-Core. It is a **blockchain bridge** (deploys and talks to contracts through NaaS/RPC providers), a **cryptography oracle** (verifies ballots, computes the sanitized encrypted tally, verifies and combines partial decryptions), a **key coordinator** (registers credentials, builds eligibility trees, coordinates the DKG and holds one key share) and the **life-cycle orchestrator** of every election. It also serves the WASM modules.

---

## 1. Responsibilities and boundaries

| Core-API does | Core-API does not |
|---|---|
| Run the election state machine and its attempts ([overview §8](../docs/overview.md#8-election-life-cycle)) | Identify people or store PII ([P1](../docs/overview.md#10-design-principles)) |
| Register credentials (with PoP) and build the eligibility tree | Decide who is eligible (the Interface does) |
| Deploy, configure and index contracts on every target, or run the DB board | Decrypt ballots, or hold more than one DSK share ([P3](../docs/overview.md#10-design-principles)) |
| Coordinate DKG and threshold decryption, and take part as one key holder | Provide UI, notifications or billing |
| Verify ballot proofs; sanitize and tally; verify and combine partials | Act as the source of truth for on-chain data ([P2](../docs/overview.md#10-design-principles)) |
| Relay and sponsor aided ballots (bundler endpoint, API keys) | |
| Serve WASM modules and record their digests, from signed release manifests ([ADR-0044](../docs/adr/0044-signed-release-manifest.md)) | |

## 2. Context

```mermaid
flowchart LR
    MAIN["Main API (Interface)"] -- "Bearer token, REST" --> API["Core-API"]
    CLIENT["Voter / authority clients"] -- "bundler JSON-RPC (API key)" --> API
    API --- DB[("Core DB")]
    API -- "RPC / NaaS" --> CHAIN["EVM chains"]
    API -- "UserOps" --> BUND["External bundlers"]
    API -- "large blobs" --> DA["DA layer"]
    API -- "KEK / operator keys" --> KMS["Secret store / KMS"]
```

## 3. Internal modules

```mermaid
flowchart TB
    HTTP["http<br/>axum router, Swagger"] --> AUTH["auth"]
    HTTP --> EL["elections<br/>state machine, attempts"]
    HTTP --> REG["registry<br/>participants, credentials, eligibility tree"]
    HTTP --> BNDL["bundler<br/>ERC-4337 endpoint, API keys"]
    HTTP --> WASM["wasm<br/>artifacts + digests"]
    EL --> KEYS["keys<br/>DKG coordination, Core's share"]
    EL --> CRYPTO["crypto<br/>verify, sanitize, tally, partials"]
    EL --> BB["bulletin<br/>BulletinBoard: EVM | DB"]
    BNDL --> CRYPTO
    BB --> CHAINM["chain<br/>providers, tx outbox, fees"]
    WORK["workers<br/>indexer, verifier, scheduler, tally, outbox, cleanup"] --> EL
    WORK --> BB
    WORK --> CRYPTO
    REG & EL & KEYS & BB & BNDL & WORK --> STORE["storage<br/>sqlx repositories, DA clients"]
```

| Module | Responsibility |
|---|---|
| `http` | axum router, request validation, error mapping, utoipa/Swagger at `/docs`; **Proposed:** versioned under `/v1` |
| `auth` | Main API Bearer tokens; issuing and checking short-lived voter API keys ([ballot submission §2.3](../docs/protocols/ballot-submission.md#23-bundler-api-keys)); one-time registration tokens ([ADR-0030](../docs/adr/0030-cli-registration-tokens.md)) |
| `elections` | Elections, attempts, configuration validation (*t ≥ 2*, ballot type, target), transition guards, audit trail |
| `registry` | Participants by external ID, credential registration with PoP checks, freezing, Merkle tree and proofs ([eligibility](../docs/protocols/eligibility.md)) |
| `keys` | DKG sessions as coordinator; running Core's own party; envelope-encrypted storage (KEK in a pluggable secret backend, [ADR-0028](../docs/adr/0028-pluggable-secret-backends.md)) and destruction of Core's DSK share; EK/EvK/CRS references ([key generation](../docs/protocols/key-generation.md)) |
| `crypto` | TFHE operations through the shared `protocol` crate: safe deserialization, proof verification, sanitization and tally, partial decryption (own share), `verify_partial`, `combine`, result decoding |
| `bulletin` | The `BulletinBoard` abstraction with `EvmBoard` and `DbBoard` implementations ([ADR-0008](../docs/adr/0008-multi-target-bulletin-board.md)) |
| `chain` | RPC/NaaS provider management per chain, contract bindings (**Proposed:** alloy), transaction outbox with nonce management and gas bumping, fee estimation for Starting |
| `bundler` | ERC-4337 JSON-RPC endpoint (`eth_sendUserOperation`, receipts) that pre-verifies ballot proofs, returns a signed submission receipt for each UserOp it accepts ([ADR-0062](../docs/adr/0062-signed-submission-receipts.md)) and forwards to NaaS bundlers. Core-API will run its own bundler later ([ADR-0026](../docs/adr/0026-erc4337-infrastructure.md)). |
| `wasm` | Registry of module artifacts and SHA-256 digests, imported from signed release manifests; serving to authenticated Main APIs |
| `workers` | Background jobs (§6) |
| `storage` | sqlx repositories for the [Core DB](../db/Design.md); IPFS client for fetching and pinning off-chain blobs ([ADR-0027](../docs/adr/0027-ipfs-client-uploads.md)) |

## 4. API surface (groups only)

| Group | Caller | Purpose |
|---|---|---|
| Elections | Main API | Create, edit (only in Ready), read; request transitions: start, stop, cancel, new attempt; readiness report and fee estimate during Ready ([ADR-0054](../docs/adr/0054-readiness-report-and-organizer-guide.md)) |
| Participants | Main API; clients holding a registration token | Add/remove voters and authorities by external ID (Ready); issue one-time registration tokens; register credentials with PoP (voters via the Main API or with a token; authorities only with a token, [ADR-0032](../docs/adr/0032-native-key-holder-agent.md)); replace credentials (with the current key's signature or a fresh token, [ADR-0036](../docs/adr/0036-registration-integrity.md)); registration progress and statistics; fetch a participant's eligibility proof |
| Voting support | Main API (for a voter), voter clients | Issue bundler API keys; bundler JSON-RPC; ballot status by leaf |
| Key holders | Key-holder agents ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md)); Main API (status only) | DKG and decryption session status, message index, deadlines |
| Election data | Main API, verifiers, auditors | Cached on-chain data: configuration (including the permissioned-chain label), counts, verification progress, results, verification reports; the attempt archive ([ADR-0057](../docs/adr/0057-verifiers-pin-and-attempt-archive.md)); the effective mapping retention ([ADR-0055](../docs/adr/0055-client-obligations-and-mapping-retention.md)) |
| WASM | Main API | Module list, versions, digests, downloads |
| Operations | Operators | Health, readiness, metrics |

Authentication: the Main API uses a Bearer token. The bundler endpoint uses the voter's time-limited API key. Operations endpoints are restricted at the deployment level.

## 5. Life-cycle orchestration

Every transition runs as **one DB transaction**: it validates the guard, changes the attempt state, writes the audit record and enqueues the on-chain transactions in the outbox. Workers then carry the work out idempotently. After a crash, Core resumes from the outbox and the indexer cursor.

| State | What Core-API does |
|---|---|
| Ready | Accept configuration edits and registrations; validate PoPs (made for the current attempt, [ADR-0050](../docs/adr/0050-registration-bound-to-attempt.md)) and replacement authorizations ([ADR-0036](../docs/adr/0036-registration-integrity.md)); refuse deadlines below the chain's lower bound ([ADR-0052](../docs/adr/0052-chain-operators-and-sequencers.md), [ADR-0053](../docs/adr/0053-deadline-schedule.md)); serve the readiness report ([ADR-0054](../docs/adr/0054-readiness-report-and-organizer-guide.md)); check DSC presence and an approved budget ([ADR-0023](../docs/adr/0023-dsc-safe-module-budgeted-operator.md)); on a start request, refuse if authorities are missing unless the Interface confirms their exclusion ([ADR-0039](../docs/adr/0039-authority-exclusion-needs-confirmation.md)); on a new attempt, keep or reset registrations as the Interface requests ([ADR-0021](../docs/adr/0021-credential-lifecycle.md)) |
| Starting | Fee estimate vs. DSC balance (wait / timeout → Ready); freeze participants; Merkle tree + proofs; publish leaf list and registration statistics; deploy via DSC (with verifier set, *q*, `min_counted`, ballot cap); run DKG as coordinator and party; on a DKG failure, `abort()` the BBSC → Failed ([ADR-0038](../docs/adr/0038-dkg-abort-ends-attempt.md)); publish key references and WASM digests; unlock |
| InProgress | Bundler endpoint with pre-verification; index ballots; verify proofs (newest first per leaf under `last_counts`, [ADR-0040](../docs/adr/0040-per-credential-ballot-cap.md)); post final statuses in batches: `verified`, `rejected` or `skipped` with its witness ([ADR-0049](../docs/adr/0049-party-bound-calls-write-once-statuses.md)); honor the re-voting policy |
| Stopped | Close at end time (or on request); finish verifying pending ballots within the verification window ([ADR-0040](../docs/adr/0040-per-credential-ballot-cap.md)) |
| Finishing | Build the counted-ballot list; sanitize and tally (plus the invalid count when `report_invalid`); publish; wait for *q* verifier attestations ([ADR-0018](../docs/adr/0018-tally-attestations-before-decryption.md), [ADR-0033](../docs/adr/0033-attestations-re-verify-every-ballot.md)); post own partial **first**; verify partials (informational); combine; post the result once *q* result attestations exist ([ADR-0037](../docs/adr/0037-core-partial-first-attested-results.md)); mark `Failed` only under ADR-0037's conditions |
| Finished / Cancelled / Failed | Destroy Core's DSK share; revoke API keys; if a BBSC was deployed, export and pin the attempt archive ([ADR-0057](../docs/adr/0057-verifiers-pin-and-attempt-archive.md)); erase the identity mapping after the election's retention period ([ADR-0021](../docs/adr/0021-credential-lifecycle.md)); apply retention rules ([db/Design.md](../db/Design.md)) |

## 6. Background workers

| Worker | Job |
|---|---|
| **Indexer** | Follows each BBSC/SAC/PSC per chain from a stored cursor; treats events as final only after a per-chain number of confirmations; handles reorgs; mirrors data into the DB |
| **Verifier** | Takes pending ballots (newest first per leaf under `last_counts`), fetches payloads, checks hashes, safe-deserializes, verifies proofs; batches final statuses into `postVerification`, marking a leaf's older pending ballots `skipped` once a newer one is verified ([ADR-0049](../docs/adr/0049-party-bound-calls-write-once-statuses.md)) |
| **Scheduler** | Deadlines: start and end time, funding timeout, and the schedule of [ADR-0053](../docs/adr/0053-deadline-schedule.md) (DKG rounds, verification, attestation, decryption and result windows); retention expiry |
| **Pinner** | Pins every IPFS object referenced by Core's elections (DKG messages, keys, leaf list, registration statistics, tally, partials); ballots are on chain ([ADR-0042](../docs/adr/0042-ballots-stay-on-chain.md)). At an attempt's end, exports and pins its archive ([ADR-0057](../docs/adr/0057-verifiers-pin-and-attempt-archive.md)) |
| **Tally** | In Finishing: sanitizes and adds the counted ballots in parallel (tree reduction), checks the result against the counted list |
| **Outbox sender** | Signs and sends queued transactions per chain and operator account; tracks nonces, gas bumping and receipts |
| **Cleanup** | Crypto-shredding, API-key and registration-token expiry, identity-mapping erasure, cache purging |

## 7. Bulletin-board abstraction

`BulletinBoard` exposes the BBSC's logical operations (initialize, post DKG message, publish keys, unlock, record ballot, post verification, stop/close, post tally, post partial, post result, cancel/fail) and a stream of board events.

| | `EvmBoard` | `DbBoard` (no-chain mode, development and tests only, [ADR-0035](../docs/adr/0035-no-chain-mode-for-tests-only.md)) |
|---|---|---|
| Storage | BBSC + storage strategy | Hash-chained, signed `board_entry` rows ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)) |
| Ballot intake | SAC (aided) or EOA (self-pay) | Core-API endpoint; Core runs the SAC/BBSC checks |
| Finality | Confirmations | Immediate (signed receipt) |
| Public verifiability | Yes | Only for whoever is given the log |

## 8. Keys and secrets

| Secret | Held as | Notes |
|---|---|---|
| Operator keys (per chain) | Pluggable secret backend: env/file in development; Vault, cloud KMS or HSM in production ([ADR-0028](../docs/adr/0028-pluggable-secret-backends.md)) | Used only by the outbox sender |
| Core's DSK share | Envelope-encrypted in `key_material`; KEK in the same pluggable backend | Never included in DB backups; destroyed at the attempt's terminal state ([ADR-0045](../docs/adr/0045-key-material-excluded-from-backups.md)) |
| Main API tokens | Configuration / secret store | Rotatable |
| Voter API keys, registration tokens | Only their hash is stored | Short-lived, scoped; tokens usable once |

Secrets, plaintext keys and external IDs never appear in logs.

**Backups.** DB backups never contain Core's DSK share ([ADR-0045](../docs/adr/0045-key-material-excluded-from-backups.md)). Backups that contain the identity mapping are kept for at most the backup retention period *B*, so an election's effective mapping retention is `mapping_retention_days` + *B*. Core-API reports it to the Interface ([ADR-0055](../docs/adr/0055-client-obligations-and-mapping-retention.md)). **Proposed:** *B* ≤ 30 days.

## 9. Compute and performance
- FHE work is CPU-heavy. It runs on a dedicated blocking thread pool (e.g. `spawn_blocking` / rayon), never on the async executor's threads.
- TFHE-rs's `set_server_key` is **thread-local**: each compute thread must set the EvK it needs. (The legacy handlers set it inside async handlers, which is fragile.)
- The EvK is large: load it once per attempt and share it across workers.
- Verification and tally are parallel by ballot, so Core can scale out to more workers.

## 10. Configuration (Proposed)

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | PostgreSQL connection |
| `BIND_ADDR` | Listen address (legacy: `0.0.0.0:4591`) |
| `CORE_INSTANCE_ID` | Unique ID of this deployment ([data formats §5](../docs/protocols/data-formats.md#5-api-and-identifier-conventions)) |
| `MAIN_API_TOKENS` | Accepted Bearer tokens (or a reference to them) |
| `CHAINS` | Per chain: RPC/NaaS URLs, bundler URLs, EntryPoint, confirmations, operator key reference; public or permissioned; forced-inclusion delay ([ADR-0052](../docs/adr/0052-chain-operators-and-sequencers.md)) |
| `BACKUP_RETENTION_DAYS` | *B*: how long DB backups are kept ([ADR-0055](../docs/adr/0055-client-obligations-and-mapping-retention.md)) |
| `KEK_REF` | Where the key-encryption key for Core's share lives |
| `DA_ENDPOINTS` | Off-chain storage endpoints |
| `WASM_DIST_DIR` | Directory of built module artifacts |
| `RUST_LOG` | Log level |

## 11. Observability
- Structured logs (**Proposed:** `tracing`) with request and attempt IDs. The bundler endpoint does not log client IP addresses, and request logs are kept briefly (**Proposed:** at most 7 days; [ADR-0056](../docs/adr/0056-accepted-v1-privacy-limits.md)).
- Metrics (**Proposed:** Prometheus): queue depths, verification throughput, outbox status, indexer lag.
- The `state_transition` table is the audit trail of every transition and its actor.

## 12. Legacy prototype in `src/`

The current code is an earlier, **server-side-FHE** design: Core generated and stored the full `ClientKey` and decrypted per-ballot checks. That contradicts [P3](../docs/overview.md#10-design-principles). Parts of it are still useful:

| Reuse | From |
|---|---|
| axum router + utoipa `OpenApi` + Swagger UI pattern | `create_router`, `ApiDoc` in [routes.rs](routes.rs) |
| PostgreSQL pool setup | [db.rs](db.rs) |
| TFHE parameter choice (compute, compact-PK and casting parameters) | `generate_tfhe_config` in [crypto.rs](crypto.rs); becomes a DKG input |
| Proof verification and expansion (`ProvenCompactCiphertextList::verify_and_expand`) | [handlers/vote.rs](handlers/vote.rs) |
| Homomorphic summation loop | `calc_sum` in [handlers/computation.rs](handlers/computation.rs) |

| Discard | Why |
|---|---|
| `init_key_gen` ([handlers/election.rs](handlers/election.rs)), server-side `generate_keys` / `generate_crs` | Keys and CRS come from the DKG |
| Decrypting validity checks with `secret_key` ([handlers/vote.rs](handlers/vote.rs)) | Replaced by sanitization ([ADR-0004](../docs/adr/0004-homomorphic-ballot-sanitization.md)) |
| `decrypt_sum` | Replaced by threshold decryption |
| Raw `bincode` (de)serialization | Replaced by safe serialization ([data formats §2](../docs/protocols/data-formats.md#2-tfhe-objects)) |
| Fixed `ENCRYPTION_METADATA` | Replaced by per-ballot metadata binding |
| `AppResult = Result<T, (StatusCode, String)>` | **Proposed:** a typed error enum mapped to HTTP responses |

## 13. Open questions
Deferred to implementation:
- ❓ Fee-estimation formula for Starting.
- ❓ When Core-API gets its own bundler ([ADR-0026](../docs/adr/0026-erc4337-infrastructure.md)).
- ❓ Which IPFS pinning services to use.
- ❓ Default deadline values, and the forced-inclusion delay of each supported chain ([ADR-0052](../docs/adr/0052-chain-operators-and-sequencers.md), [ADR-0053](../docs/adr/0053-deadline-schedule.md)).
- ❓ Schema of the readiness report ([ADR-0054](../docs/adr/0054-readiness-report-and-organizer-guide.md)) and format of the attempt archive ([ADR-0057](../docs/adr/0057-verifiers-pin-and-attempt-archive.md)).
- ❓ Bit-identical tally computation across machines ([review FEAS-03](../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact)), and the verification and tally benchmarks of [ADR-0048](../docs/adr/0048-performance-targets-before-v1.md).
