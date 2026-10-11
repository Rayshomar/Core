# Core-API — Design

> **Status:** 📐 Designed. The code currently in `src/` is a **legacy prototype** (§12) that will be replaced. · **Scope:** the Core-API service: its role, internal structure and relationships · **Last updated:** 2026-10-11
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
| Serve WASM modules and record their digests | |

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
| `bundler` | ERC-4337 JSON-RPC endpoint (`eth_sendUserOperation`, receipts) that pre-verifies ballot proofs and forwards to NaaS bundlers. Core-API will run its own bundler later ([ADR-0026](../docs/adr/0026-erc4337-infrastructure.md)). |
| `wasm` | Registry of module artifacts and SHA-256 digests; serving to authenticated Main APIs |
| `workers` | Background jobs (§6) |
| `storage` | sqlx repositories for the [Core DB](../db/Design.md); IPFS client for fetching and pinning off-chain blobs ([ADR-0027](../docs/adr/0027-ipfs-client-uploads.md)) |

## 4. API surface (groups only)

| Group | Caller | Purpose |
|---|---|---|
| Elections | Main API | Create, edit (only in Ready), read; request transitions: start, stop, cancel, new attempt |
| Participants | Main API; clients holding a registration token | Add/remove voters and authorities by external ID (Ready); issue one-time registration tokens; register credentials with PoP (via the Main API or directly with a token); fetch a participant's eligibility proof |
| Voting support | Main API (for a voter), voter clients | Issue bundler API keys; bundler JSON-RPC; ballot status by leaf |
| Key holders | Main API (for an authority), CLI | DKG and decryption session status, message index, deadlines |
| Election data | Main API | Cached on-chain data: configuration, counts, verification progress, results, verification reports |
| WASM | Main API | Module list, versions, digests, downloads |
| Operations | Operators | Health, readiness, metrics |

Authentication: the Main API uses a Bearer token. The bundler endpoint uses the voter's time-limited API key. Operations endpoints are restricted at the deployment level.

## 5. Life-cycle orchestration

Every transition runs as **one DB transaction**: it validates the guard, changes the attempt state, writes the audit record and enqueues the on-chain transactions in the outbox. Workers then carry the work out idempotently. After a crash, Core resumes from the outbox and the indexer cursor.

| State | What Core-API does |
|---|---|
| Ready | Accept configuration edits and registrations; validate PoPs; check DSC presence and an approved budget ([ADR-0023](../docs/adr/0023-dsc-safe-module-budgeted-operator.md)); on a new attempt, keep or reset registrations as the Interface requests ([ADR-0021](../docs/adr/0021-credential-lifecycle.md)) |
| Starting | Fee estimate vs. DSC balance (wait / timeout → Ready); freeze participants; Merkle tree + proofs; deploy via DSC; publish leaf list; run DKG as coordinator and party; publish key references and WASM digests; unlock |
| InProgress | Bundler endpoint with pre-verification; index ballots; verify proofs; post flags in batches; honor the re-voting policy |
| Stopped | Close at end time (or on request); finish verifying pending ballots |
| Finishing | Build the counted-ballot list; sanitize and tally (plus the invalid count when `report_invalid`); publish; wait for *k* verifier attestations ([ADR-0018](../docs/adr/0018-tally-attestations-before-decryption.md)); post own partial; verify partials; combine; post the result; mark `Failed` at a missed deadline |
| Finished / Cancelled / Failed | Destroy Core's DSK share; revoke API keys; erase the identity mapping after the election's retention period ([ADR-0021](../docs/adr/0021-credential-lifecycle.md)); apply retention rules ([db/Design.md](../db/Design.md)) |

## 6. Background workers

| Worker | Job |
|---|---|
| **Indexer** | Follows each BBSC/SAC/PSC per chain from a stored cursor; treats events as final only after a per-chain number of confirmations; handles reorgs; mirrors data into the DB |
| **Verifier** | Takes unverified ballots, fetches payloads, checks hashes, safe-deserializes, verifies proofs; batches results into `postVerification` |
| **Scheduler** | Deadlines: start and end time, funding timeout, DKG rounds, attestation and decryption windows, retention expiry |
| **Pinner** | Pins every IPFS object referenced by Core's elections (ballots, DKG messages, keys, partials) |
| **Tally** | In Finishing: sanitizes and adds the counted ballots in parallel (tree reduction), checks the result against the counted list |
| **Outbox sender** | Signs and sends queued transactions per chain and operator account; tracks nonces, gas bumping and receipts |
| **Cleanup** | Crypto-shredding, API-key and registration-token expiry, identity-mapping erasure, cache purging |

## 7. Bulletin-board abstraction

`BulletinBoard` exposes the BBSC's logical operations (initialize, post DKG message, publish keys, unlock, record ballot, post verification, stop/close, post tally, post partial, post result, cancel/fail) and a stream of board events.

| | `EvmBoard` | `DbBoard` (no-chain mode) |
|---|---|---|
| Storage | BBSC + storage strategy | Hash-chained, signed `board_entry` rows ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)) |
| Ballot intake | SAC (aided) or EOA (self-pay) | Core-API endpoint; Core runs the SAC/BBSC checks |
| Finality | Confirmations | Immediate (signed receipt) |
| Public verifiability | Yes | Only for whoever is given the log |

## 8. Keys and secrets

| Secret | Held as | Notes |
|---|---|---|
| Operator keys (per chain) | Pluggable secret backend: env/file in development; Vault, cloud KMS or HSM in production ([ADR-0028](../docs/adr/0028-pluggable-secret-backends.md)) | Used only by the outbox sender |
| Core's DSK share | Envelope-encrypted in `key_material`; KEK in the same pluggable backend | Destroyed at the attempt's terminal state |
| Main API tokens | Configuration / secret store | Rotatable |
| Voter API keys, registration tokens | Only their hash is stored | Short-lived, scoped; tokens usable once |

Secrets, plaintext keys and external IDs never appear in logs.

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
| `CHAINS` | Per chain: RPC/NaaS URLs, bundler URLs, EntryPoint, confirmations, operator key reference |
| `KEK_REF` | Where the key-encryption key for Core's share lives |
| `DA_ENDPOINTS` | Off-chain storage endpoints |
| `WASM_DIST_DIR` | Directory of built module artifacts |
| `RUST_LOG` | Log level |

## 11. Observability
- Structured logs (**Proposed:** `tracing`) with request and attempt IDs.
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
