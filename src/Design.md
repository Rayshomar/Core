# Core-API — Design

> **Status:** 🚧 Partly implemented: typed configuration, errors, request logs, the `/v1` router with `GET /v1/health` and `GET /v1/ready`, Main API Bearer authentication, the `dev` secret backend, and the no-chain `DbBoard` with its board-log endpoint are built (§3, §7, §8, §10, §11). Managed no-chain attempts also have ballot verification and the Finishing flow (§§5–7). · **Scope:** the Core-API service: its role, internal structure and relationships · **Last updated:** 2026-12-15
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
| Serve WASM modules and record their digests, from signed release manifests ([BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest)) | |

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
| `http` 🚧 | axum router, request validation, error mapping, utoipa/Swagger at `/docs`; endpoints versioned under `/v1` ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)) |
| `auth` 🚧 | Main API Bearer tokens (built, §8); issuing and checking short-lived voter API keys ([ballot submission §2.3](../docs/protocols/ballot-submission.md#23-bundler-api-keys)); one-time registration tokens ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility), built in the `registration` module, §8) |
| `elections` 🚧 | Elections, attempts, configuration validation (*t ≥ 2*, ballot type, target), transition guards, audit trail. Built: organizations, creating, reading and editing (in Ready) a `single_choice/v1` election with its attempt 1, format and staging validation, and the guards on *t*, *q*, the verifier set and the durations ([SM-01], [TD-02], [TD-03], [SM-38]; rustdoc of `elections::guards`). Built in `elections::transitions`: the transitions of an attempt with their `state_transition` audit rows and board operations, and the start guard (every authority registered, *t* ≤ *n*; [SM-25], §5). Built in `elections::configuration`: the board configuration of a frozen attempt ([DF-15]), which the Starting step records with `initialize` after its commit. Not yet: exclusion with the Interface's confirmation (#60) |
| `registry` 🚧 | Participants by external ID, credential registration with PoP checks, freezing, Merkle tree and proofs ([eligibility](../docs/protocols/eligibility.md)). Built: adding, removing and listing voters and authorities in Ready; in the `registration` module, one-time tokens, credential registration with PoP through the Main API and with a token, and the registration progress ([EL-01]–[EL-05]). Built in `registry::freeze`: the freeze at Starting, the leaf list, the tree and each participant's proof ([EL-10]), and *W* ([BT-10]). Not yet: replacement, `token_only` and statistics (#59) |
| `secrets` 🚧 | The secret backend interface shared by `keys` and `chain`: `SecretBackend` gives operator signers and KEKs, whichever store holds them; the `dev` backend (§8). Vault, cloud KMS and HSM adapters: #69 |
| `keys` | DKG sessions as coordinator; running Core's own party; envelope-encrypted storage (KEK in a pluggable secret backend, [BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)) and destruction of Core's DSK share; EK/EvK/CRS references ([key generation](../docs/protocols/key-generation.md)) |
| `crypto` 🚧 | TFHE operations through the shared `protocol` crate: safe deserialization, proof verification, sanitization and tally, partial decryption (own share), `verify_partial`, `combine`, result decoding. No-chain intake and background verification use the [shared ballot verifier](dkg/ballots.rs). |
| `clock` | The injected Unix-seconds clock of the scheduler and `DbBoard` |
| `bulletin` 🚧 | The `BulletinBoard` abstraction ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). `DbBoard` implements the no-chain board (§7), including attested results and deadline failures. `EvmBoard` is #51. |
| `chain` | RPC/NaaS provider management per chain, contract bindings (alloy, [ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)), transaction outbox with nonce management and gas bumping, fee estimation for Starting |
| `bundler` | ERC-4337 JSON-RPC endpoint (`eth_sendUserOperation`, receipts) that pre-verifies ballot proofs, returns a signed submission receipt for each UserOp it accepts ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) and forwards to NaaS bundlers. Core-API's own bundler is deferred after v1 ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)). |
| `wasm` | Registry of module artifacts and SHA-256 digests, imported from signed release manifests; serving to authenticated Main APIs |
| `workers` 🚧 | Background jobs (§6). Built: the scheduler and the no-chain verifier |
| `storage` | sqlx repositories for the [Core DB](../db/Design.md); IPFS client for fetching and pinning off-chain blobs ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |

## 4. API surface (groups only)

| Group | Caller | Purpose |
|---|---|---|
| Elections | Main API | Create, edit (only in Ready), read; request transitions: start, stop, cancel, new attempt; readiness report and fee estimate during Ready ([BA-17](../docs/adr/Base_Architecture.md#ba-17-readiness-report)) |
| Participants | Main API; clients holding a registration token | Add/remove voters and authorities by external ID (Ready); issue one-time registration tokens; register credentials with PoP (voters via the Main API or with a token; authorities only with a token, [BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)); replace credentials (with the current key's signature or a fresh token, [BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)); registration progress and statistics; fetch a participant's eligibility proof |
| Voting support | Main API (for a voter), voter clients | [No-chain ballot intake and status by leaf](http/ballots.rs) in Swagger. Intake returns an operator-signed receipt. The status read returns the recorded index, payload hash, status and any rejection reason for the requested attempt and leaf. Bundler API keys and bundler JSON-RPC follow in M7. |
| Key holders | Key-holder agents ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)); Main API (status only) | 🚧 [Signed no-chain DKG approvals and partials](http/agent.rs). The [board log](http/board.rs) supplies the session history and deadline inputs. |
| Election data | Main API, verifiers, auditors | Cached on-chain data: configuration (including the permissioned-chain label), counts, verification progress, results, verification reports; the attempt archive ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)); in no-chain mode [verifier attestations](http/agent.rs) and the board log with its signatures ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)); the effective mapping retention ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) |
| WASM | Main API | Module list, versions, digests, downloads |
| Operations | Operators | `GET /v1/health` (the process is up) and `GET /v1/ready` (the DB and each configured secret answer) are built; metrics are 📐 |

**Proposed** (until confirmed; rustdoc of `elections`, `registry`, `registration` and the Swagger descriptions hold the reference): the built endpoints of the Elections and Participants groups on the Main API:

| Endpoint | Purpose |
|---|---|
| `POST /v1/organizations` | Create by external ID; idempotent |
| `POST /v1/elections`, `GET` and `PATCH /v1/elections/{election_id}` | Create with attempt 1 in `ready`; read with the current attempt's number and state (and `missing_authorities` while a reached start time is held back by authorities without a credential, [EL-17]); edit any configuration field while that attempt is `ready` (409 otherwise); organization and external ID are immutable |
| `POST` and `GET /v1/elections/{election_id}/participants`, `POST …/participants/remove` | Batch add and batch remove (1 to 1,000, all or nothing, only in `ready`); keyset-paginated list. External IDs travel in JSON bodies, never in paths or query strings |
| `POST /v1/elections/{election_id}/registration-tokens` | Issue a one-time registration token for a participant without a credential, in `ready` |
| `POST /v1/elections/{election_id}/registrations` | Register a voter's credential with its PoP; an authority is a 403 ([EL-03]) |
| `GET /v1/elections/{election_id}/registration-progress` | Listed and registered voters and authorities |
| `POST /v1/elections/{election_id}/start`, `…/stop`, `…/cancel` | Request a transition of the current attempt: start (`ready → starting`, refused with a 409 `authorities_missing` while any authority has no credential, `threshold_above_parties` when *t* > *n*, and `tally_width_unrepresentable` when *W* needs more than 64 bits; it freezes the participants and initializes the board), stop (`in_progress → stopped`), cancel (in `ready`, `starting` and `in_progress` only). Each answers the attempt's number and new state; any other state is a 409 with its code (`not_ready`, `not_in_progress`, `cancel_not_allowed`); messages never name an external ID |
| `POST /v1/elections/{election_id}/eligibility-proof` | A participant's proof once frozen ([EL-10]): external ID and role in the JSON body; answers role, kind, credential, weight, leaf, `leaf_index`, `merkle_proof` and root; 409 `not_frozen` in `ready`, one identical 404 for an unknown participant and one outside the tree |
| `GET /v1/attempts/{attempt_id}/leaf-list` | The leaf-list bytes of a frozen no-chain attempt (`application/octet-stream`), which its `leaf_list_ref` references ([data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references)) |

The two registration-token endpoints sit outside the Main API. The registration token in their JSON body is the credential ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)). `POST /v1/registration/context` returns the fields of `reg_msg` without consuming the token; `POST /v1/registration` registers the token's participant, voter or authority. Every bad token is one identical 401.

The no-chain voter routes sit outside the Main API. Intake authenticates the submission with the voter's signature and Merkle proof. The status read returns board records for the supplied leaf without exposing the participant mapping. [Voting support](http/ballots.rs)

- **Validation** is a 422 `validation_failed` that lists every problem by field name and echoes no value; external IDs follow [DF-18], byte strings, addresses and UUIDs [DF-19].
- **Staging refusals** (each a 422 whose code names the issue that lifts it): a ballot type other than `single_choice/v1` (`ballot_type_pending_58`), `revote_policy` `last_counts` (`revote_policy_pending_61`), `registration_mode` `token_only` (`registration_mode_pending_59`), `storage_strategy` `offchain` (`storage_strategy_pending_56`), `target` `evm` (`target_pending_52`).
- **Defaults** (provisional): `max_ballots_per_leaf` 10, `min_counted` 1, DKG round 10 minutes, the four other windows 1 hour, `registration_mode` `interface_or_token`, `report_invalid` false, `mapping_retention_days` 0.
- **Weight:** authorities 0; voters 1 while the ballot type's weighting is `none`, otherwise at least 1.
- **Guards** on every create and edit, over the merged configuration (a refused edit changes nothing): *t* ≥ 2 ([SM-01]); *q* ≥ 2, or 1 only with the `insecure-dev` backend ([TD-02]); at least *q* and at most 64 (`MAX_VERIFIERS`) distinct, non-zero verifier addresses, none of them Core-API's operator address, compared as bytes ([TD-03], [SM-16]); each duration above the target's bound, 10 seconds for `none` ([SM-38]). Without an operator key, create and edit are a 503.
- **Registration** checks, in this order, in `ready` (409 otherwise): an authority's EOA is a 422 ([EL-02]); the credential's form (422); the PoP over `reg_msg` of the current attempt, before anything is stored (422, [EL-04], [EL-05]); a credential already registered in the election (409, [EL-01]); a participant that already has one (409, replacement is #59). A token is consumed only by a successful registration.

Authentication: the Main API uses a Bearer token; its endpoints declare the `bearer` security scheme in the OpenAPI document. The bundler endpoint uses the voter's time-limited API key. Operations endpoints are restricted at the deployment level.

## 5. Life-cycle orchestration

Every transition runs as **one DB transaction**: it validates the guard, changes the attempt state, writes the audit record and enqueues the on-chain transactions in the outbox. Workers then carry the work out idempotently. After a crash, Core resumes from the outbox and the indexer cursor.

> [!NOTE]
> **Proposed** (built by #142, not yet confirmed by the owner; reference: rustdoc of `elections::transitions`): until the outbox exists, a transition runs its board operation directly, **board first, then the DB**. It holds the attempt row `FOR NO KEY UPDATE` from its first read to its commit (so concurrent transitions and registrations serialize, and the later request gets a 409), checks the state and the guard, runs the board operation (a refusal rolls everything back), then writes the state and the `state_transition` row (actor `interface` with the request ID, `scheduler` or `core`; reason `requested` for a cancel, the failure reason for `failed`). If the commit fails after the board operation, the board is ahead: before every transition and at start-up, an attempt whose board phase is past its state takes that phase's state, with a `core` row and reason `reconciled` ([P2](../docs/overview.md#10-design-principles)); a board before `initialize` says nothing, and the DB never moves back. The start freezes the participants in its own transaction (eligibility rows, root, leaf list, *W*, party indexes); the board's `initialize` follows the commit, under the attempt's lock again, with the configuration read back from the frozen attempt, and then the DKG hook runs. A start whose `initialize` did not happen is resumed at start-up or by the next transition that leaves `starting`, before that transition’s board operation. The scheduler resumes DKG after start-up independently of voting deadlines ([KG-12]).

| State | What Core-API does |
|---|---|
| Ready | Accept configuration edits and registrations; validate PoPs (made for the current attempt, [BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) and replacement authorizations ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)); refuse deadlines below the chain's lower bound ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)); serve the readiness report ([BA-17](../docs/adr/Base_Architecture.md#ba-17-readiness-report)); check DSC presence and an approved budget ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)); on a start request, refuse if authorities are missing unless the Interface confirms their exclusion ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)); at a scheduled start time with authorities missing, stay in Ready and report them ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)); on a new attempt, keep or reset registrations as the Interface requests ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) |
| Starting | Fee estimate vs. DSC balance (wait / timeout → Ready); freeze participants; Merkle tree + proofs; publish leaf list and registration statistics; deploy via DSC (with verifier set, *q*, `min_counted`, ballot cap and WASM digests, all covered by `config_hash`, [ADR-0065](../docs/adr/0065-canonical-encodings.md)); run DKG as coordinator and party; on a DKG failure, `abort()` the BBSC → Failed ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)); publish key references; unlock |
| InProgress | Bundler endpoint with pre-verification; index ballots; verify proofs (newest first per leaf under `last_counts`, [BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)); post final statuses in batches: `verified`, `rejected` or `skipped` with its witness ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)); honor the re-voting policy |
| Stopped | Close at end time (or on request); finish verifying pending ballots within the verification window, or else `fail(verification_timeout)` ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) |
| Finishing | Build the counted-ballot list; sanitize and tally (plus the invalid count when `report_invalid`); publish; wait for *q* verifier attestations ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)); post own partial **first**; verify partials (informational); combine; post the result once *q* result attestations exist ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)); mark `Failed` only under the conditions of [BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results), [BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule) and [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md) (`attestation_timeout`, fewer than *t* partials, `invalid_partials`) |
| Finished / Cancelled / Failed | Destroy Core's DSK share; revoke API keys; if a BBSC was deployed, export and pin the attempt archive ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)); erase the identity mapping after the election's retention period ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)); apply retention rules ([db/Design.md](../db/Design.md)) |

🚧 In managed no-chain mode, Finishing publishes one canonical tally after verification concludes, including for an empty count. Core checks the signed quorum of the exact tally and validates the bound count and canonical ciphertext payload before opening custody. Core posts its operator partial first, records findings on posted partials and publishes the result when enough valid partials combine to the exact hash attested by a quorum. [Finishing worker](workers/finishing.rs) · [Threshold decryption §2](../docs/protocols/threshold-decryption.md#2-flow)

🚧 Direct terminal transitions and board-phase reconciliation abort any open DKG session, clear its deadline, clear the share's ciphertext and delete DKG restart state in the same DB transaction as the state and audit row. The attempt row lock serializes this work with custody writes. If the board advances before a failed DB commit, reconciliation retries cleanup. The worker reconciles after posting the result, and the scheduler also reconciles results it finds on the board, including those posted by other callers. [Lifecycle](elections/transitions.rs)

**No-chain DKG** 🚧. When a coordinator is installed, Starting freezes the selected backend and pinned TFHE parameters before recording the signed configuration. Core derives the session parameters and round windows from signed history, persists its encrypted local state before posting as party *n*, and verifies every expected slot before advancing. An expired incomplete round or authenticated conflict records an abort, failure and available blame in one transaction. Dealer batches reuse the validated board state, advancing the signed head and slot set after each append. After the last signed round closes, Core publishes the key references, checks the bytes against the signed publication and its independently finalized outputs, and saves its share before unlocking. A restarted coordinator resumes from the closed round or the authenticated durable share. The preliminary share and snapshot reads use one PostgreSQL snapshot; the final locked step rechecks custody. Permanent transcript or key mismatches abort the attempt and remove its DKG secrets. Temporary artifact unavailability leaves the attempt in Starting for a retry. The unlock entry, completed session and lifecycle audit commit together. [Coordinator](dkg/rounds.rs) · [Key generation §§3–5](../docs/protocols/key-generation.md#3-module-interface)

## 6. Background workers

| Worker | Job |
|---|---|
| **Indexer** | Follows each BBSC/SAC/PSC per chain from a stored cursor; treats events as final only after a per-chain number of confirmations; handles reorgs; mirrors data into the DB |
| **Verifier** 🚧 | With the no-chain development coordinator enabled, wakes on committed intake and polls every second for pending work independently of the scheduler. It keeps one pass per active attempt while continuing to discover work for other attempts. Each pass pages through pending indices under `single` in InProgress and Stopped, reads signed entries, checks the payload reference and runs bounded proof verification. It checks the cutoff before starting work and flushes ready verdicts during slow reads or proofs, and before starting another ballot in the last second through the cutoff. If a write-once batch races another writer, it retries its verdicts individually. Fetch and setup failures leave ballots pending for another pass ([BS-19], [BS-24], [DF-05], [SM-36]). EVM and the newest-first `last_counts` path with skips are pending. [Verifier worker](workers/verifier.rs) |
| **Scheduler** 🚧 | Deadlines: start and end time, funding timeout, and the schedule of [BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule) (DKG rounds, verification, attestation, decryption and result windows); retention expiry. Built (**Proposed** rules: rustdoc of `workers::scheduler`): every `SCHEDULER_TICK_SECS` it runs, through the transition engine with actor `scheduler`, the start at the start time (held back with authorities missing, [EL-17]), the close at the end time, Finishing once no ballot is pending or `verification_timeout` ([BS-19], [BS-24]), and `attestation_timeout`, `threshold_not_reached` and `invalid_partials` from the same log-derived deadlines and accepted entries as `DbBoard` in no-chain mode. Other boards use the tally, attestation and partial mirrors. The scheduler acts only after a deadline has passed ([SM-38]). While Starting, it resumes managed no-chain DKG rounds from signed history ([KG-12]); a separate short pass checks incomplete signed round deadlines while artifact workers are busy. Normal ticks retire cached evaluation keys for terminal attempts even after a missed callback ([DF-23]). Pending: funding timeout (#52, #67), retention expiry (#63) |
| **Pinner** | Pins every IPFS object referenced by Core's elections (DKG messages, keys, leaf list, registration statistics, tally, partials); ballots are on chain ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)). At an attempt's end, exports and pins its archive ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| **Tally** 🚧 | Separate scheduler passes publish the tally, post Core's first partial and process the result. Each resumes from the signed log after restart. For unweighted `single_choice/v1` under `single`, the worker reads the final verified indices in board order and computes the canonical tally from the frozen parameters, checked ballot bytes and approved EvK ([BT-06], [BT-15]). It runs the reference and platform checks before computing either an empty or nonempty tally ([BT-16], [BT-17], [TD-16]). Core checks the decryption gate and can post its partial while another attempt is computing or uploading a tally ([TD-11]). Result processing checks signed partials, attempts to record informational findings and can combine valid partials even if a finding cannot be recorded. It posts only on an exact hash quorum match ([DF-27]). [Finishing worker](workers/finishing.rs) |
| **Outbox sender** | Signs and sends queued transactions per chain and operator account; tracks nonces, gas bumping and receipts |
| **Cleanup** | Crypto-shredding, API-key and registration-token expiry, identity-mapping erasure, cache purging |

## 7. Bulletin-board abstraction

No-chain HTTP intake authenticates the voter and the frozen eligibility proof against the signed configuration. It pre-verifies the bounded ciphertext before requesting an append. The append checks authorization, phase, voting window, cap and `single` again under the board lock, then returns the receipt from the committed entry. [Ballot intake](dkg/ballots.rs)

`BulletinBoard` exposes the BBSC's logical operations (initialize, post DKG message, publish keys, unlock, record ballot, post verification, stop/close, post tally, post partial, post result, cancel/fail) and a stream of board events.

| | `EvmBoard` | `DbBoard` (no-chain mode, development and tests only, [BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
|---|---|---|
| Storage | BBSC + storage strategy | Hash-chained, signed `board_entry` rows ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)) |
| Ballot intake | SAC (aided) or EOA (self-pay) | `DbBoard` runs the SAC and BBSC authentication and voting rules. HTTP intake checks the ciphertext proof before append. |
| Finality | Confirmations | Immediate (signed receipt) |
| Party messages | Signed by their senders on chain | DKG messages, partials and attestations carry their senders' signatures, checked before appending ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) |
| Public verifiability | Yes | Only for whoever is given the log; Core-API serves it with all signatures, and labels the election a test election ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) |

**Interface** 🚧 (reference: rustdoc of `bulletin` and `protocol::board`). `DbBoard` implements the no-chain operations, its signed hash chain, receipts and event stream, and `protocol::board::verify_log` checks a served log; it appends an authority's DKG message only with its party-list leaf's signature ([SM-32], [DF-13]), refuses a second message with the same `(round, leaf, to)`, and Core-API serves the log at `GET /v1/attempts/{attempt_id}/board` (Swagger). The trait is `bulletin::BulletinBoard`; one board is one attempt, as one BBSC is, and `DbBoard` is the no-chain board. `DbBoard` authenticates ballot signatures and Merkle proofs, enforces the voting window, party-list exclusion, the per-leaf cap and `single`, and appends write-once verification batches through the verification deadline ([BS-19], [BS-24]). `close` requires the end time, `stop` requires `Open`, and cancellation is available only before the end time (BA-15 point 4). `post_tally` checks the final statuses, counted list and data commitments before moving the board to `Tallying` ([TD-05], [DF-05]). `DbBoard` authenticates tally and result attestations, derives the decryption window from the log and accepts one partial per configured party with Core first. Inline partial bytes are checked against their reference at admission and during log verification ([DF-05]). Any caller can post a result with *q* distinct attestations of its hash ([SM-22]). The board enforces each failure reason against the log and its clock ([BS-24], [SM-23]). The trait has no SQL or `seq` arithmetic, so `EvmBoard` (#51) implements it too. The shared behavior suite is `tests/board_suite/`: every test is written against `impl BulletinBoard`, the rules' tests through a `BoardHarness` (a board from a config, its time, signed ballots, partials and attestations as named actors), so #51 can implement the harness on Anvil. `tests/board_conformance.rs` and `tests/board_rules_conformance.rs` run it on `DbBoard` and hold the `DbBoard`-only tests. `tests/scheduler.rs` exercises all four failures and result reconciliation on the real board.

> [!NOTE]
> **Proposed** (declared by #132, built by #133 and #134 for `DbBoard`, not yet confirmed by the owner):
> - **Payloads:** an entry's payload is `abi.encode` of one struct of `protocol::board`: `Configuration` (kind 1: `ElectionConfig`, the party list with Core-API last, *t*, the eligibility group and `testElection`, the last two outside `config_hash`), `DkgMessage` (kind 4: `session_id`, round, the sender's leaf, `to` with `BROADCAST = 0xffff`, a BlobRef and the bytes under `calldata`/`storage`) and `Transition` (kind 9: action code, reason, data).
> - **`publishKeys`:** no kind of its own (ADR-0069 point 5): a kind-9 transition with action `1` whose data is `abi.encode(PublishedKeys)` (EK, EvK, CRS, the $\mathrm{VK}_k$, transcript hash). Action codes: `1` publish keys, `2` unlock, `3` stop, `4` close, `5` cancel, `6` abort (data: the blame BlobRef), `7` fail.
> - **Submitters:** Core-API posts its own DKG messages with leaf zero as the operator; an authority's message carries its SSK signature over `keccak256(payload)` in its credential kind's encoding ([DF-21]), checked against the configuration entry's party list.
> - **Receipt:** `seq`, `entry_hash`, the log's `head_hash` when issued, and the operator's EIP-191 signature over `entry_hash` (on the no-chain board, the entry's own signature), which covers `seq` and the log before it.
> - **Events:** one `BoardEvent` per entry (configured, DKG message, ballot, verification batch, cipher tally, attestation, partial, result or transition), streamed from the start or after an opaque `Cursor` the caller may store, then waiting for new ones.
> - **Rows:** `board_entry.kind` holds the snake_case name of the entry kind (`configuration`, `dkg_message`, `transition`, …); `created_at` is the timestamp in whole seconds.
> - **Appends:** each append uses a transaction-level advisory lock on the attempt, so `seq` has no gaps under concurrency. The coordinator can commit several DKG entries in one transaction. Other calls append one entry and a refused call appends nothing. The phase, published keys, configuration and ballot status guards use the board log ([P2](../docs/overview.md#10-design-principles)).
> - **Managed DKG rounds:** the signed opening and the frozen duration delimit admission. The closing record prevents further posts to that round. Authority board signatures are distinct from the signatures checked by the coordinator on the ceremony payload. Earlier boards with no backend ID retain their original admission rules. [No-chain entry formats](../docs/protocols/data-formats.md#6-no-chain-board-entries)
> - **Duplicates:** a DKG message whose `(round, leaf, to)` is already on the board is refused, told by the payload bytes, never by the signature ([DF-22]).
> - **Served log:** `GET /v1/attempts/{attempt_id}/board?from_seq=&limit=` (Election data, behind the Main API Bearer check; ❓ whether agents and verifiers may read it without a Main API token) returns the board ID, the operator (`coreOperator` of the configuration entry), `test_election: true` ([DF-15]), the head's `seq` and `entry_hash`, and at most 256 entries with both signatures in `0x` lowercase hex, none after that head; 404 for an unknown or EVM attempt.
> - **`DbBoard` events:** read from the log by `seq`; an append wakes the streams of the same board at once, and every stream re-reads the log each second, so appends by another instance arrive too. A cursor is the big-endian `seq` of the last event delivered.
>
> **Proposed** by #145 for the rest of the board (built by #146–#148, not yet confirmed by the owner):
> - **Payloads:** `Ballot` (kind 2: leaf, index, payload hash, role, kind, weight, board ID, then credential, Merkle proof, BlobRef and bytes, fixed-size fields first), `BallotVerification` (kind 3: one batch of `indices`, `statuses`, `witnesses`, the shape #135 proposes; `rejected`'s reason code is in the witness slot; status codes `0` pending, `1` verified, `2` rejected, `3` skipped), `CipherTally` (kind 5: see [data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)), `Attestation` (kind 6: `session_id`, subject, verifier address, attested hash; subject codes `1` tally, `2` result; result attestations share kind 6, as [data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries) has no kind for them), `PartialDecryption` (kind 7: `session_id`, the party's leaf, zero for Core-API, BlobRef, bytes) and `ElectionResult` (kind 8: result hash, bytes). `postPartialVerification` is a kind-9 transition with action `8` whose data is `abi.encode(PartialVerification)`.
> - **Ballot intake:** a `BallotSubmission` holds role, kind, credential, weight, Merkle proof, bytes and signature; the board computes the leaf. A ballot's index is consecutive from 0. The entry records the voter's `submitter_signature`. The board refuses kind-3 leaves ([DF-21]; ❓ in #38) and policies other than `single` (#61). Log verification checks the signature and eligibility proof ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)).
> - **Ballot state:** each kind-2 or kind-3 append updates both the indexed guard state and the `ballot` mirror in its transaction. The verifier uses the mirror to select pending indices and the signed log to read the corresponding ballots. The leaf status route reads the committed mirror. Admission authenticates the ballot before accessing the guard state, which can be rebuilt from the signed log ([DB §4.20](../db/Design.md#420-db_board_ballot_state-and-db_board_ballot_checkpoint)).
> - **Attestations:** a verifier signs `keccak256(payload)` with its account key as kind 2 does ([DF-13], [DF-21]); one attestation per verifier per subject, told by the payload ([DF-22]).
> - **Tally, partial and result mirrors:** the same transaction as the append projects the tally, both attestation subjects, partials and informational verification findings. The decryption guards read the validated count and hash stored with the signed tally entry. The result entry moves the board to `Finished` and the engine reconciles the attempt to match. A canonical single-choice result is decoded against the signed ballot parameters and count and stored in the result mirror in the append transaction. [DB §4.11](../db/Design.md#411-tally-partial_decryption-result-mirror) and [§4.19](../db/Design.md#419-tally_attestation-mirror) describe replay.
> - **Times:** the voting window ends at `endTime`. An action at the end of a verification, attestation, decryption or result window is in time, and `fail` is allowed only after that deadline (`now > deadline`). The scheduler and board count the *q*-th accepted tally attestation in log order to set the decryption deadline. The result deadline counts from the decryption deadline. `Lifecycle::no_chain_with_clock` injects the scheduler's `clock::Clock` into its boards via `DbBoard::with_clock`. *q* tally attestations below `min_counted` keep the window closed, and `attestation_timeout` also covers them ([ADR-0075](../docs/adr/0075-fix-finishing-wire-formats-and-empty-tally.md), S12). Core publishes the canonical zero tally on empty input to start that window. The tally, partial and result codecs are shared with the CLI ([Data Formats §2.1](../docs/protocols/data-formats.md#21-finishing-payloads)).
> - **Refusals:** one typed `BoardError` per rule, mapped into `ApiError`: 403 for who is calling (not eligible, a party leaf, not a verifier), 400 for an unknown index or a malformed payload, 409 for what the log or the time refuses. Checks run in a fixed order where two could apply: the phase first, then the payload's board, the sender and its signature, then the rule.

On a managed no-chain board, only the coordinator can record the signed `PublishKeys` and `Unlock` transitions. It reads the exact key references on recovery and keeps the signed messages for transcript replay. [Data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)

The no-chain tally producer supplies the separate commitment to the inline counted list and the canonical payload bytes for calldata or storage. For off-chain storage it uploads the payload through the configured Kubo transport and posts the committed reference ([DF-25], [BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)). The board checks the phase, pending statuses, ordered counted indices and commitments atomically. Concurrent publishers converge on one accepted append. [Tally publication](workers/finishing.rs)

## 8. Keys and secrets

| Secret | Held as | Notes |
|---|---|---|
| Operator keys (per chain) | Pluggable secret backend: env/file in development; Vault, cloud KMS or HSM in production ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)) | Used only by the outbox sender |
| Core's DSK share | Envelope-encrypted in `core_secret.dsk_share` with a KEK from the pluggable backend | Excluded from logical backups and destroyed at the attempt's terminal state ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)) |
| Core's DKG restart state | Envelope-encrypted in `core_secret.dkg_snapshot` with the same KEK | Excluded from logical backups and deleted when the share is durably stored or the attempt terminates ([DB Design §4.9](../db/Design.md#49-dkg_session-and-dkg_message-mirror-plus-coordinator-state)) |
| Main API tokens | Environment or file (`MAIN_API_TOKENS`, `MAIN_API_TOKENS_FILE`); only SHA-256 digests are kept in memory | Several valid at once; rotation below |
| Voter API keys, registration tokens | Only their hash is stored | Short-lived, scoped; tokens usable once |

Secrets, plaintext keys and external IDs never appear in logs.

**Core DKG custody** 🚧. For no-chain attempts, custody checks the frozen party list and backend against the board, the canonical session ID and the session mirror. Writes require `Starting`, a locked board and an open session. Each KEK envelope binds its purpose, attempt, session, party index, backend and KEK ID, and the ciphertext hash is checked before unwrapping. An identical share write preserves the stored envelope. The coordinator persists the finalized share and any inner unsealing secret together inside that envelope. The no-chain coordinator uses this boundary for restart state and the final share. The KEK-wrapped finalized payload contains the Keccak-256 hash of the ABI-encoded publication, a 32-byte random inner passphrase and the sealed share, in that order. During Finishing the worker checks the digest against the signed publication before unsealing the share. [Custody](dkg/custody.rs)

**Secret backend** 🚧 (the interface and the `dev` backend; reference: rustdoc of `secrets`). `SecretBackend` has two calls: `signer(key_ref)` returns an `OperatorSigner` and `kek(key_ref)` returns a `Kek`. `Debug` output and errors of all three never carry secret material.
- `SECRET_BACKEND` is required and is `dev` until the Vault/KMS adapters (#69). The `dev` backend reads keys from environment variables or files, for development and tests only, and Core logs a warning at start-up.
- A key reference is `env:<VAR>` or `file:<path>`. The secret is `0x` and 64 lowercase hex digits (a file may end with one newline); a secp256k1 key of 0 or at least the curve order is refused. Core loads each configured secret once at start-up, so a bad one stops it, and `GET /v1/ready` checks each again.
- Operator signature: 65 bytes `r‖s‖v`, `v` 27 or 28, low `s`, deterministic nonce (RFC 6979). `sign_eip191` signs the `eth_signed_message_hash` of the digest, as board entries need ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)).
- Wrap format of a KEK: `0x01 ‖ nonce (24 bytes, OS RNG) ‖ XChaCha20-Poly1305(KEK, nonce, aad, plaintext)` ([ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)). The first byte versions the format; the associated data binds the wrap to its context, so changing it fails the unwrap. Unwrapped secrets are zeroized on drop.
- `kek_id` is the public name of a KEK, stored next to what it wraps (`core_secret.dsk_share.kek_id`, [db/Design.md §4.10](../db/Design.md#410-key_material-mirror-and-core_secretdsk_share-core-owned)). In the `dev` backend it is `dev:` and the first 16 hex digits of SHA-256(`"rayshomar/kek-id/v1"` ‖ KEK).

**Main API tokens** 🚧. Tokens come from exactly one of `MAIN_API_TOKENS` (comma-separated `label:token`) and `MAIN_API_TOKENS_FILE` (one `label:token` per line; blank lines and lines starting with `#` are skipped); an empty set refuses start-up.
- Token format: a label of `[a-z0-9_-]{1,32}`; a token of 32 to 256 bytes in 0x21–0x7E except `,` and `:`. Labels and tokens are unique.
- Rotation: several tokens are valid at once, so add the new token, move the caller, then remove the old one. With a file, `kill -HUP` re-reads it; a failed reload keeps the current set.
- The Bearer check is a layer on the Main API sub-router under `/v1`; `/v1/health`, `/v1/ready` and `/docs` stay open (restricted at the deployment level, §4). Every failure is one `401` with a fixed body and `WWW-Authenticate: Bearer`. The caller's label reaches handlers for audit records; the token never does.

> [!NOTE]
> **Proposed** (built by #122/#123, not yet confirmed by the owner): the token format and limits, the `dev` key text format, the wrap format and the `kek_id` derivation above. Per-chain operator keys come with `CHAINS` (#53).

**Registration tokens** 🚧 ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility); reference: rustdoc of `registration`). The Main API issues one per participant without a credential, while the attempt is in `ready`.
- Format: 32 bytes from the OS RNG, written `0x` and 64 lowercase hex digits, returned once. Only the SHA-256 of the 32 bytes is stored (`registration_token.token_hash`), and a token is looked up by it; the token text is zeroized after use and never appears in logs, errors or `Debug` output.
- Expiry: `ttl_secs` is 1 second to 30 days, 7 days by default; an expired token is refused. Removing a participant deletes its tokens. Deleting expired rows is the Cleanup worker's (§6).
- Single use: a registration holds the token row locked until its commit and sets `used_at` only when it succeeds, so a refused registration leaves the token usable and two concurrent ones register once.
- An unknown, malformed, expired or used token, or one of a removed participant, is one identical `401`.

> [!NOTE]
> **Proposed** (built by #140, not yet confirmed by the owner): the token format, the lifetimes, the endpoints and status codes of §4, and the rules of the configuration guards (the 10-second bound of `none`, *q* distinct non-zero verifiers, the 503 without an operator key).

**Backups.** Logical backups exclude Core's share and DKG restart state ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [backup and restore instructions](../db/README.md#5-backups)). Backups that contain the identity mapping are kept for at most the backup retention period *B*, so an election's effective mapping retention is `mapping_retention_days` + *B*. Core-API reports it to the Interface ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)). *B* is at most 30 days ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).

## 9. Compute and performance
- FHE work is CPU-heavy. It runs on a dedicated blocking thread pool (e.g. `spawn_blocking` / rayon), never on the async executor's threads.
- TFHE-rs's `set_server_key` is **thread-local**: each compute thread must set the EvK it needs. (The removed legacy handlers set it inside async handlers, which is fragile.)
- The EvK is large. The no-chain coordinator verifies the signed board history in pages through Unlock before loading the EvK. It streams against the signed size and kind limit, checks the hash and parses on a blocking thread ([DF-23]). Concurrent workers share one successful load per attempt, and failed loads can be retried. After restart the cache is rebuilt on demand. [Coordinator](dkg/outputs.rs)
- No-chain intake applies the provisional bound for the frozen shape and TFHE parameters and preflights the current leaf guards before loading keys or reading the ciphertext with TFHE. The atomic append rechecks the guards. The shared verifier loads EK and CRS against the signed publication and caches successful loads alongside the EvK. Committed ballots retain priority over intake during key setup. They queue for the shared proof compute slot once their keys are ready, allowing other attempts to verify while a key load is pending. Intake receives a retryable error while committed ballots have priority or the compute slot is busy. On a blocking thread, `verify_ballot` applies the shape limit, scopes the casting key to its calling thread and rebuilds the metadata using the recorded leaf. Core catches ballot-level unwinds as rejections. [Ballot verification](dkg/ballots.rs)
- The tally and its reference check run on blocking threads outside the attempt lock. A separate rayon pool schedules independent ballot and tree operations, each in a one-thread pool for deterministic carry propagation ([ADR-0071](../docs/adr/0071-canonical-tally-computation.md)). Verification and deadline passes can continue during tally computation. Tally builds pin the FFT plan and use scalar kernels.
- Deploy Core-API on a Linux VM with the **x86-64-v2-AES** CPU model ([ballot types §1.6](../docs/protocols/ballot-types.md#16-tally-platforms), [BT-17]). An unlisted CPU or reference digest mismatch blocks tally publication and logs the CPU, listed status and build.

## 10. Configuration

Variables marked ✅ are built ([README](README.md#configuration)); the rest is **Proposed** and kept with the issue that implements it. Anything invalid is reported at start-up, all problems together, without echoing a value.

| Variable | Meaning |
|---|---|
| `DATABASE_URL` ✅ | PostgreSQL connection |
| `RUN_MIGRATIONS` ✅ | `true` runs the embedded sqlx migrations (`db/migrations/`) at start-up; default `false` ([db/Design.md §6](../db/Design.md#6-migrations)) |
| `BIND_ADDR` ✅ | Listen address; default `0.0.0.0:4591` |
| `CORE_INSTANCE_ID` ✅ | Unique ID of this deployment ([data formats §5](../docs/protocols/data-formats.md#5-api-and-identifier-conventions)) |
| `MAIN_API_TOKENS` ✅ / `MAIN_API_TOKENS_FILE` ✅ | Accepted Bearer tokens, inline or from a file (reloaded on SIGHUP); exactly one of the two (§8) |
| `SECRET_BACKEND` ✅ | Which secret backend holds the operator keys and the KEK ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)); `dev` until the Vault/KMS adapters |
| `OPERATOR_KEY_REF` ✅ | Where the operator key lives, until `CHAINS` carries one per chain (#53) |
| `CHAINS` (#53) | Per chain: RPC/NaaS URLs, bundler URLs, EntryPoint, confirmations, operator key reference; public or permissioned; forced-inclusion delay ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| `BACKUP_RETENTION_DAYS` ✅ | *B*: how long DB backups are kept, at most 30 ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)) |
| `KEK_REF` ✅ | Where the key-encryption key for Core's share lives (`env:` / `file:`, §8) |
| `DKG_BACKEND`, `DKG_IPFS_RPC` ✅ | Opt in to native development DKG and configure its Kubo HTTP(S) RPC origin |
| `DA_ENDPOINTS` | General off-chain storage endpoints |
| `WASM_DIST_DIR` | Optional [signed distribution](../wasm/README.md#interface-integration-and-no-chain-demo), configured with `WASM_TRUST` |
| `WASM_TRUST` | Release threshold and public keys as JSON or `development` in debug builds |
| `RUST_LOG` ✅ | `tracing` filter; default `info` |
| `LOG_FORMAT` ✅ | `json` (default) or `pretty` |
| `SCHEDULER_TICK_SECS` ✅ | Seconds between two scheduler ticks, 1 to 3600; default 5 (**Proposed**) |

## 11. Observability
- Structured logs (`tracing`, [ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)) with request and attempt IDs ✅. Every response carries a request ID in `x-request-id`. Request logs hold the method, the matched route template (`/v1/things/{id}`), the status and the latency, never the URI, query string, headers, bodies or client IP, because paths will carry external IDs ([P1](../docs/overview.md#10-design-principles)). The bundler endpoint does not log client IP addresses, and request logs are kept for at most 7 days ([BA-27](../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).
- Metrics (Prometheus, [ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)): queue depths, verification throughput, outbox status, indexer lag.
- The `state_transition` table is the audit trail of every transition and its actor.

## 12. Legacy prototype in `src/`

The earlier code was a **server-side-FHE** prototype: Core generated and stored the full `ClientKey` and decrypted per-ballot checks. That contradicts [P3](../docs/overview.md#10-design-principles), so it was removed on 2026-10-15, together with its integration test (`tests/`) and schema (`db/init.sql`). The last version is on `main` at commit [`14725b4`](https://gitlab.raygostaran.ir/rayshomar/core/-/blob/14725b46c66a0440b9406e5e0d4d32434e212ec2/src).

What stayed in `src/` was a skeleton (start-up, the PostgreSQL pool, an axum router with Swagger UI and `GET /health`); #121–#123 replaced it with the foundations of §3 (`config`, `error`, `logging`, `http`, `auth`, `secrets`, `storage`).

Still worth reusing from the removed code:

| Reuse | From (commit `14725b4`) |
|---|---|
| TFHE parameter choice: `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` for compute, `PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` for the compact public key, `PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` for casting; becomes a DKG input. ✅ Reused as `TfheParams::V1` in [`protocol::fhe`](../protocol/src/fhe.rs) (#23), which names the sets these aliases are under TFHE-rs 1.8.1, `V1_8_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, `V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2` and `V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2` (#110) | `generate_tfhe_config` in [crypto.rs](https://gitlab.raygostaran.ir/rayshomar/core/-/blob/14725b46c66a0440b9406e5e0d4d32434e212ec2/src/crypto.rs) |
| Proof verification and expansion (`ProvenCompactCiphertextList::verify_and_expand`) | [handlers/vote.rs](https://gitlab.raygostaran.ir/rayshomar/core/-/blob/14725b46c66a0440b9406e5e0d4d32434e212ec2/src/handlers/vote.rs) |
| Homomorphic summation loop. Used as a reference only: `single_choice/v1`'s `Valid` in [`protocol::ballot`](../protocol/src/ballot/single_choice.rs) (#116) sums the entries in the fixed left fold with `add_parallelized` of [ADR-0071](../docs/adr/0071-canonical-tally-computation.md) point 7; the tally sum is the canonical computation of ADR-0071 in [`protocol::ballot::tally`](../protocol/src/ballot/tally.rs) | `calc_sum` in [handlers/computation.rs](https://gitlab.raygostaran.ir/rayshomar/core/-/blob/14725b46c66a0440b9406e5e0d4d32434e212ec2/src/handlers/computation.rs) |

| Not carried over | Why |
|---|---|
| `init_key_gen`, server-side `generate_keys` / `generate_crs` | Keys and CRS come from the DKG |
| Decrypting validity checks with `secret_key` | Replaced by sanitization ([BA-04](../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization)) |
| `decrypt_sum` | Replaced by threshold decryption |
| Raw `bincode` (de)serialization | Replaced by safe serialization ([data formats §2](../docs/protocols/data-formats.md#2-tfhe-objects)) |
| Fixed `ENCRYPTION_METADATA` | Replaced by per-ballot metadata binding |
| `AppResult = Result<T, (StatusCode, String)>` | ✅ Replaced by `ApiError`, a typed error enum mapped to JSON HTTP responses ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)) |

## 13. Open questions
Deferred to implementation:
- ❓ Fee-estimation formula for Starting.
- ❓ Which IPFS pinning services to use.
- ❓ Default deadline values, and the forced-inclusion delay of each supported chain ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)).
- ❓ Schema of the readiness report ([BA-17](../docs/adr/Base_Architecture.md#ba-17-readiness-report)). The attempt archive is a CAR file ([DF-16](../docs/protocols/data-formats.md#4-large-data-and-blob-references), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).
- ❓ The verification and tally benchmarks of [BA-09](../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) on x86-64-v2-AES (bit-identical tallies: [ADR-0071](../docs/adr/0071-canonical-tally-computation.md)).
