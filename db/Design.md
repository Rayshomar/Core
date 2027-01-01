# Core DB — Design

> **Status:** ✅ Implemented: every table of §4 is built as a migration, including the backup-excluded DKG restart state and share (§§4.9–4.10). The legacy prototype schema was removed (§7). · **Scope:** Core-API's PostgreSQL schema, the life cycle of its rows, retention and migrations · **Last updated:** 2026-12-09
>
> Read [docs/overview.md](../docs/overview.md) first. Once migrations exist they become the reference: every table and column carries a SQL `COMMENT ON` matching this document, and this document is updated in the same merge request as the migration.

---

## 1. Principles

- **No PII** ([P1](../docs/overview.md#10-design-principles)). The only identifiers of people are opaque external IDs from the Interface; no column may hold names, emails, phone numbers or national IDs.
- **Chain first** ([P2](../docs/overview.md#10-design-principles)). Tables fall into two classes:
  - **Core-owned:** state that exists only in Core, such as configuration before deployment, registrations, API keys, Core's key share, the outbox and job state. Logical backups exclude Core's DSK share and DKG restart state ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)).
  - **Mirror:** copies of on-chain data (contracts, ballots, DKG messages, tally, partials, results) that the indexer can **rebuild from the chain**. In no-chain mode, `board_entry` is the bulletin board itself and is Core-owned.
  - **Proposed for no-chain mode.** `DbBoard` projects ballot and verification entries into the `ballot` mirror in the append transaction. These rows can be rebuilt by replaying `board_entry` in sequence (§4.8).
- **Secrets are encrypted or hashed.** Core's DSK share is envelope-encrypted; API keys are stored as hashes.
- **IDs:** UUID v7 primary keys ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)). On-chain values are stored as raw `bytea`: addresses 20 bytes, hashes 32 bytes.

## 2. Entity-relationship overview

**Tenancy, configuration and eligibility:**

```mermaid
erDiagram
    organization ||--o{ election : owns
    organization ||--o{ deployer : owns
    deployer ||--o{ election : funds
    deployer ||--o{ contract : deploys
    election ||--|{ election_attempt : "runs as"
    election ||--o{ participant : lists
    election_attempt ||--o{ eligibility : commits
    participant ||--o{ eligibility : "appears in"
    election_attempt ||--o{ attempt_contract : uses
    contract ||--o{ attempt_contract : "used by"
    participant ||--o{ api_key : holds
    election_attempt ||--o{ api_key : issues
    participant ||--o{ registration_token : "registers with"
```

**Protocol data of one attempt:**

```mermaid
erDiagram
    election_attempt ||--o{ ballot : receives
    election_attempt ||--o| dkg_session : "keys via"
    dkg_session ||--o{ dkg_message : exchanges
    election_attempt ||--o| dkg_snapshot : "Core's restart state (core_secret)"
    election_attempt ||--o{ key_material : holds
    election_attempt ||--o| dsk_share : "Core's share (core_secret)"
    election_attempt ||--o| tally : "sums into"
    election_attempt ||--o{ partial_decryption : "decrypted by"
    election_attempt ||--o| result : publishes
    election_attempt ||--o{ chain_tx : sends
    election_attempt ||--o{ board_entry : "logs (no-chain)"
    election_attempt ||--o{ state_transition : audits
    election_attempt ||--o{ tally_attestation : "attested by"
```

Also: `ballot.participant_id → participant`. `indexer_cursor` and `wasm_artifact` stand alone.

## 3. Enumerated types

| Type | Values |
|---|---|
| `deployer_scope` | `organization`, `election`, `operator` |
| `deployment_target` | `evm`, `none` |
| `revote_policy` | `single`, `last_counts` |
| `storage_strategy` | `calldata`, `storage`, `offchain` |
| `attempt_state` | `ready`, `starting`, `in_progress`, `stopped`, `finishing`, `finished`, `cancelled`, `failed` |
| `participant_role` | `voter`, `authority` |
| `credential_kind` | `p256`, `secp256k1`, `eoa` |
| `contract_kind` | `bbsc`, `sac`, `psc` |
| `ballot_source` | `core_bundler`, `external` |
| `ballot_status` | `staged`, `submitted`, `on_chain`, `verified`, `rejected`, `skipped`, `failed` ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) |
| `dkg_status` | `open`, `completed`, `aborted` |
| `key_kind` | `ek`, `evk`, `crs`, `vk` (Core's DSK share is not a kind: it lives in `core_secret.dsk_share`, §4.10) |
| `partial_status` | `posted`, `valid`, `invalid` |
| `registration_mode` | `interface_or_token`, `token_only` ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) |
| `registration_channel` | `interface`, `token` |
| `attestation_subject` | `tally`, `result` ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)) |
| `tx_status` | `pending`, `sent`, `mined`, `confirmed`, `failed`, `replaced` |

A `BlobRef` column (`jsonb`) holds `{strategy, hash, size, uri, locator}` as in [data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references).

## 4. Tables

### 4.1 `organization` (Core-owned)
A tenant: the organization an election belongs to ([BA-14](../docs/adr/Base_Architecture.md#ba-14-deployer-contract)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `external_id` | text | no | Opaque organization ID from the Interface; unique |
| `created_at`, `updated_at` | timestamptz | no | Timestamps |

**Life cycle:** created by the Interface before its first election; never deleted while elections reference it.

### 4.2 `deployer` (Core-owned, address mirrored)
A DSC and its scope.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `organization_id` | uuid → organization | yes | Owner organization; null for `operator` scope |
| `scope` | deployer_scope | no | Organization, election or operator |
| `chain_id` | bigint | no | Chain where it lives |
| `address` | bytea(20) | no | DSC address; unique with `chain_id` |
| `multisig` | jsonb | yes | Owners (addresses) and threshold, as configured on chain |
| `created_at` | timestamptz | no | |

**Life cycle:** registered in Ready (or earlier for organization/operator scopes). Its balance is read live from the chain, not stored.

### 4.3 `election` (Core-owned)
The stable identity and configuration of an election across attempts.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key; part of registration messages |
| `organization_id` | uuid → organization | no | Tenant |
| `external_id` | text | no | Opaque ID from the Interface; unique per organization |
| `name` | text | no | Election title (published on the BBSC) |
| `ballot_type` | text | no | Ballot type `id`, e.g. `multi_choice/v1` ([ballot types](../docs/protocols/ballot-types.md)) |
| `ballot_params` | jsonb | no | Ballot type parameters (candidates, groups, weighting, …) |
| `start_at`, `end_at` | timestamptz | no | Voting window |
| `threshold` | smallint | no | *t*; `CHECK (threshold >= 2)` |
| `revote_policy` | revote_policy | no | [BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) |
| `storage_strategy` | storage_strategy | no | [BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability) |
| `verifier_set` | jsonb | no | Addresses of the tally verifiers proposed by the Interface and approved by the authorities in DKG round 0; must not include Core's operator ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)) |
| `attestations_required` | smallint | no | *q*; `CHECK (attestations_required >= 1)`. Core-API requires at least 2, and allows 1 only with the `insecure-dev` backend ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)) |
| `min_counted` | integer | no | Minimum counted ballots for decryption; `CHECK (min_counted >= 1)`; protocol floor ❓ ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) |
| `max_ballots_per_leaf` | smallint | no | Ballot cap per credential, rejected ones included; `CHECK (max_ballots_per_leaf >= 1)` ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) |
| `dkg_round_secs` | integer | no | Length of each DKG round ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)) |
| `verification_window_secs` | integer | no | Time after the end in which every ballot must get a final status ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)) |
| `attestation_window_secs` | integer | no | Time after `postTally` for *q* tally attestations. A posted count below `min_counted` also fails after this window ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [ADR-0075](../docs/adr/0075-fix-finishing-wire-formats-and-empty-tally.md)) |
| `decryption_window_secs` | integer | no | Time after the decryption window opens for *t* partials ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)) |
| `result_window_secs` | integer | no | Time after the decryption window ends for *q* result attestations ([BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule)) |
| `registration_mode` | registration_mode | no | Default `interface_or_token` ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) |
| `report_invalid` | boolean | no | Whether the result includes the invalid-ballot count ([BA-04](../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization)) |
| `mapping_retention_days` | integer | no | Days after Finished before the identity mapping is erased; 0 = at Finished ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) |
| `target` | deployment_target | no | `evm` or `none` (no-chain mode) |
| `chain_id` | bigint | yes | Required when `target = evm` |
| `deployer_id` | uuid → deployer | yes | DSC funding it; required when `target = evm` |
| `allowed_origins` | text[] | yes | Deferred after v1, so not created in v1 ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)): client origins whose WebAuthn signatures the SAC accepts; NULL = no restriction ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) |
| `current_attempt_id` | uuid → election_attempt | yes | The latest attempt |
| `created_at`, `updated_at` | timestamptz | no | |

The five durations take Core-API's defaults when the Interface sets none, and must each exceed the target chain's forced-inclusion delay; Core-API checks this, because the delay is chain configuration, not a column ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

**Life cycle:** created with attempt 1 in Ready. Editable only while the current attempt is in Ready.

### 4.4 `election_attempt` (Core-owned state + mirrored references)
One run of an election ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `election_id` | uuid → election | no | Parent |
| `attempt_no` | integer | no | 1, 2, …; unique with `election_id` |
| `state` | attempt_state | no | Current state |
| `bbsc_address` | bytea(20) | yes | Set when deployed (known in advance via CREATE2) |
| `eligibility_root` | bytea(32) | yes | Set when participants are frozen at Starting |
| `leaf_list_ref` | jsonb (BlobRef) | yes | Published leaf list, `{strategy, hash, size, uri}` with `hash` `0x` lowercase hex (**Proposed**, #37) |
| `leaf_list` | bytea | yes | The leaf-list bytes `leaf_list_ref` references, `abi.encode(LeafEntry[])` in `leaf_index` order ([data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references), **Proposed**, #37); set at Starting and kept after the identity mapping is erased, so it is never rebuilt from `participant` |
| `tally_width` | smallint | yes | *W* computed at Starting ([ballot types §1.2](../docs/protocols/ballot-types.md#12-widening-and-overflow)) |
| `wasm_pins` | jsonb | yes | Frozen manifest version and `digests` mapping artifact paths to SHA-256 values for the board |
| `protocol_version`, `tfhe_version`, `tfhe_params` | text | yes | Versions recorded on the BBSC |
| `params_hash` | bytea(32) | yes | Hash of the canonical ballot parameters, recorded on the BBSC ([ballot types §1](../docs/protocols/ballot-types.md#1-the-ballot-type-framework)) |
| `zk_compute_load` | text | yes | `verify` or `proof`, recorded on the BBSC ([BA-09](../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)) |
| `backend_id` | text | yes | DKG backend recorded on the BBSC; must be in a signed release manifest ([BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest)) |
| `chain_permissioned` | boolean | no | Default false. True if the target chain is permissioned; the attempt then carries the label "no guarantee against the chain operator" ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| `archive_ref` | jsonb (BlobRef) | yes | Archive of the attempt's off-chain objects, exported at its terminal state ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| `failure_reason` | text | yes | For `failed` (e.g. `dkg_aborted`, [BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions); `verification_timeout`, `attestation_timeout`, `invalid_partials`, [BA-16](../docs/adr/Base_Architecture.md#ba-16-deadline-schedule), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) and for returns from Starting to Ready (funds timeout) |
| `excluded_authorities` | jsonb | yes | Authorities excluded at Starting with the Interface's confirmation, and when it was given ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) |
| `registration_stats_ref` | jsonb (BlobRef) | yes | Published registration statistics ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) |
| `registrations_reset` | boolean | no | Default false (always false for attempt 1). For later attempts: whether the Interface asked to reset registrations ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) |
| `state_changed_at`, `created_at`, `updated_at` | timestamptz | no | |

**Life cycle:** created in Ready; moves through the states. Terminal attempts are kept forever (small, and part of the audit history).

### 4.5 `participant` (Core-owned)
A voter or authority of an election, by opaque ID, with their credential.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `election_id` | uuid → election | no | Election |
| `external_id` | text | no | Opaque voter/authority ID from the Interface; unique with `(election_id, role)`. The same external ID may be both a voter and an authority, as two rows with separate credentials ([eligibility §1](../docs/protocols/eligibility.md#1-credentials)) |
| `role` | participant_role | no | Voter or authority |
| `weight` | bigint | no | Default 1; used by weighted ballot types; 0 for authorities |
| `credential_kind` | credential_kind | yes | Null until registered |
| `credential` | bytea | yes | SPK (64 B) or address (20 B); unique per election when not null |
| `pop` | bytea | yes | Proof of possession that was verified |
| `pop_attempt_no` | integer | yes | Attempt number the PoP was made for; carried-over credentials keep it ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) |
| `replacement_auth` | bytea | yes | Signature by the previous credential that authorized the latest replacement, if any ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) |
| `registered_via` | registration_channel | yes | How the current credential was registered |
| `registered_at` | timestamptz | yes | Last registration time |
| `party_index` | smallint | yes | Authorities only: index in the key-holder list |
| `created_at`, `updated_at` | timestamptz | no | |

**Life cycle:**
- Rows are created and removed by the Interface while the current attempt is in Ready. Credentials are set and replaced during Ready. A replacement needs a signature by the current credential or a fresh token; authorities register only with a token ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
- Participants without a credential at Starting are simply not included in `eligibility`.
- When a new attempt opens with `registrations_reset = true`, `credential_kind`, `credential`, `pop`, `pop_attempt_no`, `replacement_auth`, `registered_via` and `registered_at` are cleared. Otherwise they carry over and remain replaceable during Ready ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- After Finished plus `election.mapping_retention_days`, the Cleanup worker clears `credential_kind`, `credential`, `pop`, `pop_attempt_no`, `replacement_auth` and `registered_at`, and replaces `external_id` with a random placeholder, so the link between person and credential is gone ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)). Backups taken earlier keep it until they expire (§5).

### 4.6 `eligibility` (Core-owned; root mirrored)
Each included participant's leaf and Merkle proof for one attempt ([eligibility](../docs/protocols/eligibility.md)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key, part 1 |
| `participant_id` | uuid → participant | no | Primary key, part 2 |
| `leaf` | bytea(32) | no | Leaf hash; unique per attempt |
| `leaf_index` | integer | no | Position in the sorted leaf list |
| `proof` | bytea[] | no | Sibling hashes |
| `created_at` | timestamptz | no | |

**Life cycle:** written once, when participants are frozen at Starting; never updated.

### 4.7 `contract` and `attempt_contract` (mirror)
Deployed BBSC/SAC/PSC contracts, and which attempts use which reusable contract.

| `contract` column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `deployer_id` | uuid → deployer | no | Deploying DSC |
| `kind` | contract_kind | no | BBSC, SAC or PSC |
| `chain_id`, `address` | bigint, bytea(20) | no | Unique together |
| `version` | text | no | Contract version |
| `deploy_tx` | bytea(32) | yes | Deployment transaction |
| `deployed_block` | bigint | yes | |
| `created_at` | timestamptz | no | |

`attempt_contract(attempt_id → election_attempt, contract_id → contract)` links an attempt to its BBSC and to the SACs/PSC it uses. Its primary key is both columns.

**Life cycle:** inserted when deployments confirm (Starting); never deleted.

### 4.8 `ballot` (mirror, plus staging)
Every ballot of an attempt, from staging through verification ([ballot submission](../docs/protocols/ballot-submission.md)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | Attempt |
| `leaf` | bytea(32) | no | Submitting credential's leaf |
| `participant_id` | uuid → participant | yes | Resolved from `leaf` |
| `board_index` | bigint | yes | Index on the BBSC; unique per attempt when set |
| `payload_hash` | bytea(32) | no | keccak256 of the ballot bytes |
| `payload` | bytea | yes | Cached ballot bytes (purgeable once on chain or DA) |
| `payload_ref` | jsonb (BlobRef) | yes | Where the bytes live |
| `source` | ballot_source | no | Through Core's bundler or external (self-pay / other bundler) |
| `status` | ballot_status | no | See below |
| `reject_reason` | text | yes | For `rejected` / `failed` |
| `user_op_hash` | bytea(32) | yes | Aided path |
| `tx_hash`, `block_number`, `log_index` | bytea(32), bigint, integer | yes | Inclusion |
| `skip_witness_index` | bigint | yes | For `skipped`: board index of the newer verified ballot of the same leaf ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) |
| `verification_tx_id` | uuid → chain_tx | yes | Transaction that posted the status |
| `created_at`, `updated_at` | timestamptz | no | |

**Status flow:** `staged → submitted → on_chain → verified | rejected | skipped`. The last three mirror the BBSC's final statuses and never change ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). With `last_counts`, a leaf's older pending ballots become `skipped`, without verification, once a newer one is verified ([BA-20](../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). Which ballot counts, and which are superseded, is derived and not stored. `failed` means it never reached the chain. External ballots start at `on_chain`.

No-chain HTTP intake verifies the proof before append. A refused request adds neither a signed entry nor a ballot row. On success the existing board transaction inserts the mirror at `on_chain` while the ballot is pending verification. [Ballot intake](../src/dkg/ballots.rs)

**Proposed for no-chain mode.** Each ballot entry writes an `external`, `on_chain` row in the same transaction, with its index, leaf, payload hash, bytes and inline BlobRef. `participant_id` comes from the frozen `eligibility` row for the leaf when available. The UUID v7 derives from the entry's timestamp and hash, and `created_at` and `updated_at` start at that timestamp. Each verification batch projects final statuses, records rejection codes as decimal text, and sets `updated_at` to the verification entry's timestamp. `skip_witness_index` is empty under `single`. The scheduler reads the mirror to find pending ballots, while board guards use `board_entry`.

The no-chain verifier pages through `on_chain` indices and uses the `board_entry_ballot_index_idx` expression index to find the original signed ballot entry by attempt and its ABI index word. The signed append and its transaction finalize the guard state and pending mirror rows together. The status route reads recorded rows by attempt and leaf, showing `on_chain` as `pending`. [Verifier worker](../src/workers/verifier.rs)

**Indexes:** `(attempt_id, status)` for the verifier; `(attempt_id, leaf)` for re-voting.

**Life cycle:** InProgress and Stopped. `staged` / `failed` rows of a Cancelled attempt are deleted.

### 4.9 `dkg_session` and `dkg_message` (mirror, plus coordinator state)
DKG sessions and their transcript ([key generation](../docs/protocols/key-generation.md)).

| `dkg_session` column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | Unique: one session per attempt; an aborted session ends the attempt ([BA-15](../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) |
| `session_id` | bytea(32) | no | On-chain session ID |
| `backend` | text | no | DKG backend ID |
| `round` | integer | no | Current round |
| `round_deadline` | timestamptz | yes | Signed opening time plus the frozen round duration for no-chain attempts. Cleared after the last round closes or when the attempt terminates. |
| `status` | dkg_status | no | |
| `transcript_hash` | bytea(32) | yes | Final transcript hash |
| `backend_data` | bytea | yes | Public backend data for partial verification and combination, mirrored from the signed DKG transcript |
| `blame` | jsonb | yes | Authenticated evidence, if available at abort. No-chain equivocation records the party, leaf and both signed entry hashes. |
| `created_at`, `updated_at` | timestamptz | no | |

| `dkg_message` column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `session_id` | uuid → dkg_session | no | Session |
| `round` | integer | no | Round |
| `from_party` | smallint | no | Sender index |
| `to_party` | smallint | yes | Recipient index; null = broadcast |
| `payload_hash` | bytea(32) | no | |
| `payload_ref` | jsonb (BlobRef) | no | |
| `tx_hash`, `block_number` | bytea(32), bigint | yes | Inclusion |
| `created_at` | timestamptz | no | |

Unique: `(session_id, round, from_party, to_party)`. **Life cycle:** Starting only.

For managed no-chain attempts, the signed configuration and round transitions are authoritative. The coordinator projects the session and its current round in the same transaction as the signed opening, and the board mirrors each admitted message with its signed timestamp. A coordinator abort records blame and the failed attempt alongside the signed board entry. Direct terminal transitions and board-phase reconciliation mark open sessions aborted and clear their deadlines. Completed sessions retain their status. [Coordinator](../src/dkg/rounds.rs) · [No-chain round records](../docs/protocols/data-formats.md#6-no-chain-board-entries)

**Core's DKG restart state** ✅. [The migration](migrations/20261209000001_core_dkg_snapshot.up.sql) defines one `core_secret.dkg_snapshot` row per attempt, with a KEK-wrapped snapshot, its Keccak-256 hash and the KEK's public ID. Custody updates it during Starting and deletes it in the transaction that first saves the share or records a terminal state. The snapshot can recover the share, so logical backups exclude it. [Custody](../src/dkg/custody.rs)

### 4.10 `key_material` (mirror) and `core_secret.dsk_share` (Core-owned)
`key_material` references the public keys. Core's own encrypted share is a row of `core_secret.dsk_share`, in a schema of its own ([ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md) point 4).

`key_material`:

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | Attempt |
| `kind` | key_kind | no | EK, EvK, CRS or $\mathrm{VK}_k$ |
| `party_index` | smallint | yes | Set exactly for `vk` |
| `hash` | bytea(32) | no | Hash recorded on the BBSC |
| `ref` | jsonb (BlobRef) | yes | The public object's location |
| `data` | bytea | yes | Cached public object |
| `created_at` | timestamptz | no | |

Unique: `(attempt_id, kind, party_index)`, a NULL `party_index` counting as one value: one EK, EvK and CRS per attempt, one VK per party.
For inline development ceremonies, Core can rebuild the EK, CRS and VK rows from the signed dealer broadcast after checking them against the signed publication ([KG-13], [DF-05]).

`core_secret.dsk_share`:

| Column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key: at most one share per attempt ([SM-02](../docs/security-model.md#3-security-properties)). Deleting the attempt fails while the row exists (no cascade) |
| `party_index` | smallint | no | Core-API's key-holder index (party $n$) |
| `hash` | bytea(32) | no | Hash of the share's ciphertext |
| `data` | bytea | yes | The **envelope-encrypted** share; NULL exactly when `destroyed_at` is set |
| `kek_id` | text | no | Which key-encryption key sealed the share (its derivation and the wrap format: [src/Design.md §8](../src/Design.md#8-keys-and-secrets)) |
| `destroyed_at` | timestamptz | yes | When the share was crypto-shredded |
| `created_at` | timestamptz | no | |

**Life cycle:**
- In Starting, Core records the signed key references, mirrors inline key bytes and writes the authenticated share. The share commit also mirrors the transcript hash and public backend data. The next step checks availability and opens the board, completing the session in the same commit as the lifecycle audit.
- Schema `core_secret` holds the share and DKG restart state. No object outside the schema depends on them, so logical backups can exclude the schema ([BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share), [SM-07](../docs/security-model.md#3-security-properties)). [DB backup and restore instructions](README.md#5-backups)
- In the transaction that records Finished, Cancelled or Failed, the share's `data` is set to NULL, `destroyed_at` is set and any remaining snapshot is deleted. A retry preserves the original tombstone.
- Inline keys have checked bytes in `data`. Off-chain keys can be fetched by the signed reference, including the EvK under every strategy. The signed round log remains available to replay the public transcript.

### 4.11 `tally`, `partial_decryption`, `result` (mirror)

| `tally` column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key |
| `counted_list_hash` | bytea(32) | no | Hash of the counted-ballot index list |
| `counted_count` | integer | no | Number of counted ballots |
| `cipher_tally_hash` | bytea(32) | no | |
| `cipher_tally_ref` | jsonb (BlobRef) | no | |
| `computed_at` | timestamptz | no | |
| `posted_tx_id` | uuid → chain_tx | yes | |

| `partial_decryption` column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | Unique with `party_index` |
| `party_index` | smallint | no | Key holder; the BBSC accepts one partial per party ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) |
| `share_hash` | bytea(32) | no | Hash of share + proof |
| `share_ref` | jsonb (BlobRef) | no | |
| `status` | partial_status | no | Posted, then valid/invalid after Core's check (informational; verifiers attest the result, [BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)) |
| `tx_hash` | bytea(32) | yes | |
| `created_at`, `updated_at` | timestamptz | no | |

| `result` column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key |
| `result` | jsonb | no | Decoded result per ballot type |
| `result_hash` | bytea(32) | no | Hash posted on the BBSC |
| `posted_tx_id` | uuid → chain_tx | yes | |
| `created_at` | timestamptz | no | |

**Life cycle:** Finishing; kept forever.

**Proposed** for no-chain mode. The kind-5 append writes `tally` in its transaction, with the entry's timestamp as `computed_at` (the scheduler's post time) and a null `posted_tx_id`. A kind-7 append writes one `partial_decryption` row with the configuration's one-based party index, the BlobRef and share hash, and status `posted`. The entry determines its UUID and both timestamps. Action 8 of kind 9 updates its status to `valid` or `invalid` and sets `updated_at` from that entry. A kind-8 append writes the decoded JSON of a supported canonical single-choice result, with its attested hash and the entry timestamp ([DF-27]). The log and its configuration supply the data for rebuilding the mirrors. Decryption guards read the log.

### 4.12 `chain_tx` (Core-owned) — transaction outbox
Every transaction Core sends, so work survives crashes and nonces stay consistent.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `chain_id` | bigint | no | |
| `attempt_id` | uuid → election_attempt | yes | Related attempt, if any |
| `purpose` | text | no | e.g. `deploy_election`, `post_verification`, `post_tally` |
| `from_address`, `to_address` | bytea(20) | no | Operator account; target |
| `calldata` | bytea | no | |
| `value` | numeric | no | Native value (usually 0) |
| `nonce` | bigint | yes | Assigned when sent; unique with `(chain_id, from_address)` |
| `gas` | jsonb | yes | Limits and fees used, including bumps |
| `status` | tx_status | no | |
| `tx_hash` | bytea(32) | yes | Latest hash |
| `tries` | integer | no | Send attempts |
| `last_error` | text | yes | |
| `created_at`, `updated_at` | timestamptz | no | |

**Life cycle:** enqueued inside the transition's DB transaction; finished rows kept for audit (pruning policy deferred to implementation).

### 4.13 `indexer_cursor` (Core-owned)

| Column | Type | Null | Meaning |
|---|---|---|---|
| `chain_id`, `contract_address` | bigint, bytea(20) | no | Primary key |
| `last_block` | bigint | no | Last fully processed block |
| `last_block_hash` | bytea(32) | no | For reorg detection |
| `updated_at` | timestamptz | no | |

### 4.14 `api_key` (Core-owned)
Time-limited bundler API keys ([ballot submission §2.3](../docs/protocols/ballot-submission.md#23-bundler-api-keys)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | Scope: attempt |
| `participant_id` | uuid → participant | no | Scope: credential holder |
| `key_hash` | bytea(32) | no | Hash of the key; the key itself is never stored |
| `expires_at` | timestamptz | no | |
| `revoked_at` | timestamptz | yes | |
| `last_used_at` | timestamptz | yes | |
| `created_at` | timestamptz | no | |

**Life cycle:** InProgress; all revoked at the attempt's terminal state; deleted after expiry (grace period deferred to implementation).

### 4.15 `wasm_artifact` (Core-owned)

> **Status:** ✅ The [registry](../src/wasm.rs) indexes verified files at startup. The signed distribution supplies the bytes and digests.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `module` | text | no | `signing`, `dkg`, `encryption`, `decryption` |
| `version` | text | no | Release version |
| `file` | text | no | Artifact file name |
| `sha256` | bytea(32) | no | Digest pinned on BBSCs and used for SRI |
| `size` | bigint | no | |
| `manifest_version` | text | no | The signed release manifest that lists this artifact ([BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest)) |
| `published_at` | timestamptz | no | |

Unique: `(module, version, file)`.

### 4.16 `board_entry` (Core-owned; no-chain mode only)
The bulletin board itself when `target = none` ([data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key, part 1 |
| `seq` | bigint | no | Primary key, part 2 |
| `prev_hash` | bytea(32) | no | Previous entry hash |
| `kind` | text | no | Event kind |
| `payload` | bytea | no | ABI-encoded event fields |
| `created_at` | timestamptz | no | Core's timestamp (part of the hash) |
| `entry_hash` | bytea(32) | no | |
| `signature` | bytea | no | Core operator signature |
| `submitter_signature` | bytea | yes | Voter signature over the no-chain ballot hash ([DF-20]), or authority or verifier signature over `keccak256(payload)` for DKG messages, partials and attestations ([DF-13], [data formats §6](../docs/protocols/data-formats.md#6-no-chain-board-entries), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)) |
| `tally_guard` | bytea(36) | yes | The checked count and cipher-tally hash for a validated tally. Stored with the signed append so phase and deadline guards can read it without loading the tally payload. |

**Append-only:** no updates or deletes, enforced by a trigger; the runtime role's grants (`SELECT, INSERT` only) are a deployment step, see [db/README.md](README.md) §2 ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)).

### 4.17 `state_transition` (Core-owned) — audit trail

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | bigserial | no | Primary key |
| `attempt_id` | uuid → election_attempt | no | |
| `from_state`, `to_state` | attempt_state | no | |
| `actor` | text | no | `interface`, `scheduler` or `core` |
| `reason` | text | yes | e.g. `funds_insufficient`, `dkg_aborted`, `threshold_not_reached` |
| `request_id` | text | yes | Correlates with the Main API request |
| `chain_tx_id` | uuid → chain_tx | yes | On-chain transition, if any |
| `created_at` | timestamptz | no | |

**Append-only;** kept forever.

### 4.18 `registration_token` (Core-owned)
One-time tokens for direct registration, e.g. from `rayshomar-cli` ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Primary key |
| `participant_id` | uuid → participant | no | The participant the token registers |
| `token_hash` | bytea(32) | no | Hash of the token; the token itself is never stored |
| `expires_at` | timestamptz | no | |
| `used_at` | timestamptz | yes | Set on first (and only) use |
| `created_at` | timestamptz | no | |

**Life cycle:** issued by the Interface while the attempt is in Ready; consumed once; deleted after expiry.

### 4.19 `tally_attestation` (mirror)
Verifier attestations of the cipher tally and of the result ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)).

| Column | Type | Null | Meaning |
|---|---|---|---|
| `attempt_id` | uuid → election_attempt | no | Primary key, part 1 |
| `verifier` | bytea(20) | no | Primary key, part 2: verifier address |
| `subject` | attestation_subject | no | Primary key, part 3: `tally` or `result` |
| `attested_hash` | bytea(32) | no | The attested cipher-tally hash or result hash |
| `tx_hash` | bytea(32) | no | Attestation transaction |
| `block_number` | bigint | no | |
| `created_at` | timestamptz | no | |

**Life cycle:** Finishing; kept forever.

**Proposed** for no-chain mode. Each kind-6 attestation is mirrored in its append transaction with subject `tally` or `result`, as identified by its payload. The non-null `tx_hash` and `block_number` store the entry hash and sequence. `created_at` is the entry's timestamp. These fields let a replay rebuild the same rows.

### 4.20 `db_board_ballot_state` and `db_board_ballot_checkpoint` (no-chain projections)

`DbBoard` updates both projections in the transaction that appends a ballot or verification batch. The guard state is independent of the application `ballot` mirror. It has indexed lookups by leaf for the ballot cap and re-voting, by ballot index for write-once verification, and by status for pending and counted ballots ([BS-15], [BS-16], [BS-23], [SM-36]). When the checkpoint is absent or behind the latest ballot or verification entry, the next operation that uses the guard state rebuilds it from the signed log under the attempt lock. If an authenticated ballot is then refused by the cap or re-voting guard, the rebuilt checkpoint persists without an append or change to the application mirror.

| Table | Columns | Meaning |
|---|---|---|
| `db_board_ballot_state` | `attempt_id` (uuid), `ballot_index` (bigint), `leaf` (bytea(32)), `status` (smallint) | Primary key `(attempt_id, ballot_index)`. The index and leaf come from the ballot entry. Status code 0 is pending, 1 verified, and 2 rejected. |
| `db_board_ballot_checkpoint` | `attempt_id` (uuid), `log_seq` (bigint) | One checkpoint per attempt, recording the sequence of the last `board_entry` represented in the projection. |

## 5. Data across the life cycle

| State | Created | Updated | Deleted / destroyed |
|---|---|---|---|
| Ready | organization, deployer, election, election_attempt, participant, registration_token | participant credentials, election config | participants removed by the Interface; credentials cleared on a reset |
| Starting | eligibility, contract, attempt_contract, dkg_session, dkg_message, key_material, core_secret.dkg_snapshot, core_secret.dsk_share, chain_tx | election_attempt (root, BBSC, pins, versions, statistics, excluded authorities), core_secret.dkg_snapshot | DKG snapshot deleted when the share is durable |
| InProgress | ballot, api_key, chain_tx | ballot status | — |
| Stopped | chain_tx | ballot status | — |
| Finishing | tally, tally_attestation (tally and result), partial_decryption, result, chain_tx | partial status | — |
| Finished | — | election_attempt (archive) | Core's DSK share destroyed and any DKG snapshot deleted; API keys revoked; cached payloads purgeable; identity mapping erased after the retention period |
| Cancelled / Failed | — | election_attempt (archive, if a BBSC was deployed) | Core's DSK share destroyed and any DKG snapshot deleted; API keys revoked; never-published (`staged` / `failed`) ballots deleted |

Every transition also appends to `state_transition`.

**Retention:**
- Public data (everything mirrored from chain) MAY be purged and re-indexed at any time.
- Core-owned audit data (`state_transition`, `chain_tx`, `board_entry`) is kept.
- The `external_id ↔ credential` mapping in `participant` is erased after the election's `mapping_retention_days` ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle), [security model T13](../docs/security-model.md#4-threats-and-mitigations)).
- **Backups.** Logical backups exclude `core_secret`, which holds Core's DSK share and restart state (§§4.9–4.10). Physical backups, WAL archives, snapshots and replicas copy the whole schema ([db/README.md §5](README.md#5-backups)). Backups are kept for at most the backup retention period *B*, at most 30 days ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)), so the mapping is fully gone `mapping_retention_days` + *B* after Finished ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)).

## 6. Migrations
- Migrations live in `db/migrations/` and are managed with **sqlx** (`sqlx migrate add -r <name>` creates reversible up/down files; `sqlx migrate run` applies them). Core-API MAY also run them at startup with `sqlx::migrate!`.
- Every `CREATE TABLE` / `ALTER` is accompanied by `COMMENT ON TABLE` / `COMMENT ON COLUMN` matching §4, so `\d+` in `psql` shows the documentation.
- Compile-time-checked queries (`sqlx::query!`) need a database or offline metadata: run `cargo sqlx prepare` and commit the `.sqlx/` directory so builds work without a live DB.
- A migration that changes a table MUST update this document in the same merge request.

## 7. Legacy schema
The prototype's schema (`init.sql`) was removed with the legacy prototype on 2026-10-15 ([src/Design.md §12](../src/Design.md#12-legacy-prototype-in-src)). Its `election` table held the full `secret_key`, which is incompatible with [P3](../docs/overview.md#10-design-principles); nothing from it is carried over. The migrations in `db/migrations/` replace it table by table.

## 8. Open questions
Deferred to implementation:
- ❓ Pruning policy for `chain_tx`; grace period for expired `api_key` and `registration_token` rows.
- ❓ Whether `board_entry` is also used as a local journal in EVM mode.
