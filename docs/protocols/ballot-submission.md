# Ballot Submission

> **Status:** 🚧 Partly implemented · **Scope:** from an encrypted ballot on the voter's device to a verified ballot on the bulletin board · **Last updated:** 2026-12-31
>
> Decisions: [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) (storage, ballots on chain), [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes) (signatures), [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) (sponsorship), [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) (re-voting and its limits, rejections, ballot cap, verification order, write-once statuses), [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) (bundlers, [client obligations](client-obligations.md)), [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) (stated limits), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) (WebAuthn assertions), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md) (no-chain board, `verification_timeout`), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md) (v1 deferrals), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md) (typed metadata, board ID, no-chain signature). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `BS-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

There are two paths to the BBSC: **aided** (an ERC-4337 UserOp sponsored by the organizer) and **self-pay** (a normal transaction from the voter's wallet). Both produce the same ballot record and go through the same verification.

---

## 1. The ballot payload

> **Status:** 🚧 The [Rust `encryption` crate](../../wasm/encryption/src/lib.rs) checks the frozen inputs and returns canonical ciphertext with its proof and payload hash for `single_choice/v1`. It uses the same metadata as [`protocol::fhe::verify_ballot`](../../protocol/src/fhe.rs). The [browser conformance test](../../wasm/encryption/tests/browser_proof.rs) checks both worker modes. EVM submission is #54.

The encryption module ([wasm/Design.md §6](../../wasm/Design.md#6-module-encryption)) uses these values:

| Field | Content |
|---|---|
| `ct` | A TFHE `ProvenCompactCiphertextList` holding the encoded entries ([ballot types](ballot-types.md)), with its ZK proof, safe-serialized ([data formats](data-formats.md)) |
| `metadata` | The bytes used internally to bind the proof (below) |
| `payload_hash` | `keccak256(serialized ct)` |

**Metadata binding.** The proof is built with `metadata`, and verification fails if any part differs:

```
metadata = abi.encode( "rayshomar/ballot/v1", uint256 chain_id, address bbsc, bytes32 eligibility_leaf )
```

This ties the ballot to one chain, one BBSC (and so one attempt), and one credential. Copying someone else's ciphertext and submitting it under another credential fails verification ([security model T2](../security-model.md#4-threats-and-mitigations)). In no-chain mode, `chain_id = 0` and `bbsc` is the attempt's board ID, its UUID left-padded to an address ([data formats §5](data-formats.md#5-api-and-identifier-conventions), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)).

Requirements:
- **[BS-01]** The encryption module MUST check that the EK, the CRS and the ballot-type parameters it uses match the hashes on the BBSC before encrypting.
- **[BS-02]** The voter's client MUST keep `payload_hash` until it has confirmed inclusion (§5).
- Proofs are built with **`ZkComputeLoad::Verify`**: lighter proving on the voter's device, heavier verification on Core-API and verifiers. The setting is recorded in the BBSC configuration ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)); `protocol::fhe::TfheParams` fixes it with the parameter set, and verification refuses other settings ([BS-25]).

## 2. Aided path (ERC-4337)

```mermaid
sequenceDiagram
    autonumber
    actor V as Voter (encryption + signing modules)
    participant C as Core-API
    participant BU as NaaS bundler
    participant EP as EntryPoint
    participant SAC as SAC
    participant PSC as PSC
    participant B as BBSC

    V->>C: request bundler API key (via Interface)
    C-->>V: time-limited key (scoped to election + credential)
    V->>V: validate + encode + encrypt with proof → ct, payload_hash
    V->>V: build UserOp (sender = SAC, nonce key = H(leaf), paymaster = PSC)
    V->>V: sign userOpHash with SSK (P-256 / WebAuthn / k1)
    V->>C: eth_sendUserOperation to Core's bundler endpoint (API key)
    C->>C: pre-verify ZK proof, reject early if invalid
    C-->>V: signed submission receipt
    C->>BU: forward UserOp
    BU->>EP: handleOps
    EP->>SAC: validateUserOp (Merkle proof, signature, call data, nonce)
    EP->>PSC: validatePaymasterUserOp (known SAC, BBSC state, allowance, budget)
    EP->>SAC: execute
    SAC->>B: submitBallot(leaf, ballot data)
    B->>B: check phase, time window, re-vote policy, store, emit BallotSubmitted
    V->>BU: eth_getUserOperationReceipt → tx hash
    V->>B: read record, compare payload_hash
```

### 2.1 UserOp contents
| UserOp field | Value |
|---|---|
| `sender` | The SAC assigned to this voter's batch |
| `nonce` | `EntryPoint.getNonce(SAC, key)` with `key = uint192(keccak256(leaf))`. This 2D nonce lets many voters share one SAC without colliding. |
| `callData` | `SAC.execute(BBSC, submitBallot(leaf, ballot_data))` |
| `signature` | `abi.encode(role, kind, credential, weight, merkle_proof, sig)`; `sig` is raw ECDSA-P256, a WebAuthn assertion, or a secp256k1 signature over `userOpHash`, encoded as in [data formats §3.1](data-formats.md#31-signature-encodings) ([DF-21]) |
| `paymasterAndData` | The PSC address plus its parameters |

`ballot_data` is always the full serialized `ct`: in calldata (also when the election's strategy is `offchain`) or in contract storage. Ballots never go to IPFS, so every party sees the same ballots ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)).

### 2.2 What each contract MUST check

> **Status:** ✅ Implemented. The [BBSC](../../contracts/src/BulletinBoard.sol) enforces the aided submission checks, including the cap and re-voting policy. The [SAC](../../contracts/src/SharedAccount.sol) checks the proof, signature, role, board call, leaf and nonce key for secp256k1, raw P-256 and WebAuthn. The [PSC](../../contracts/src/Paymaster.sol) checks the active board and SAC, reads board state and reserves budget and per-leaf allowances before execution ([ADR-0076](../adr/0076-paymaster-settlement.md)).

- **SAC:**
  - **[BS-03]** the Merkle proof of the leaf against the root it holds for the target BBSC;
  - **[BS-04]** the signature by the credential; a WebAuthn assertion only as [EL-15] allows;
  - after v1, when the election lists allowed origins, the WebAuthn origin ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md));
  - **[BS-05]** **that `callData` targets the BBSC's `submitBallot` (or, for `role = authority`, an authority function) with the same `leaf`**. Without this check, voter A could submit as voter B or call arbitrary contracts;
  - **[BS-06]** the nonce key equals `H(leaf)`.
- **PSC** ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)):
  - **[BS-07]** the sender is a known SAC;
  - **[BS-08]** the call targets the active BBSC;
  - **[BS-09]** the BBSC's state allows the call (phase, and under `single` no pending or verified ballot of the leaf);
  - **[BS-10]** the election's sponsorship budget is not exceeded;
  - **[BS-11]** the leaf is below its allowance: the ballot cap for voter leaves.
- **BBSC:**
  - **[BS-12]** the caller is a registered SAC;
  - **[BS-13]** the leaf is not in the party list ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship));
  - **[BS-14]** the attempt is `InProgress` and `block.timestamp` is inside the voting window;
  - **[BS-15]** the leaf has submitted fewer than `max_ballots_per_leaf` ballots in this attempt, rejected ones included ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap));
  - **[BS-16]** the re-voting policy (§4).

### 2.3 Bundler API keys
- Issued by Core-API through the Interface, scoped to one election and one credential, short-lived, and rate-limited.
- For every UserOp it accepts, the endpoint returns a **submission receipt** signed with the operator key (`rayshomar/receipt/v1`, [data formats §3](data-formats.md#3-hashing-and-domain-separation)). A receipt for a ballot that never reaches the BBSC is evidence against the relay; no receipt tells the client to use another bundler ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- They gate access to Core-API's bundler endpoint. For now that endpoint pre-verifies ballots and forwards them to NaaS bundlers; Core-API's own bundler is deferred after v1 ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)). Permissioned chains need a bundler provided by the chain operator until then.
- A voter MAY instead use any public bundler that supports the EntryPoint in use. Most public bundlers need an account or API key, so for most voters this is not a practical way around a censoring relay ([security model T9](../security-model.md#4-threats-and-mitigations)).
- **[BS-17]** Clients SHOULD therefore offer at least two independent bundlers ([client obligations §4](client-obligations.md#4-submission-paths)).
- **[BS-18]** Clients SHOULD tell voters that they can switch to self-pay by re-registering before the freeze ([client obligations §4](client-obligations.md#4-submission-paths)).

## 3. Self-pay path

> **Status:** 🚧 Partly implemented. The [BBSC](../../contracts/src/BulletinBoard.sol) checks the wallet's Merkle proof and applies the same submission rules as on the aided path. Verification and client inclusion are covered in §5.


```mermaid
sequenceDiagram
    autonumber
    actor V as Voter (wallet + encryption module)
    participant B as BBSC
    participant C as Core-API (indexer)
    V->>V: validate + encode + encrypt with proof → ct, payload_hash
    V->>B: submitBallotDirect(weight, merkle_proof, ballot_data) from EOA
    B->>B: verify Merkle proof of leaf(voter, EOA, msg.sender, weight), phase, window, cap, re-vote policy
    B-->>C: event BallotSubmitted
    C->>C: fetch ct, verify proof
    C->>B: postVerification
    V->>B: read record, compare payload_hash
```

The voter pays gas. Everything after submission is the same as on the aided path.

## 4. Re-voting and rejections

> **Status:** 🚧 Partly implemented. The [BBSC](../../contracts/src/BulletinBoard.sol) enforces the cap and re-voting policies, including retries after rejection and write-once statuses with a witness for `skipped`. The no-chain worker posts write-once verdicts under `single`, with [status and rejection reason available by attempt and leaf](../../src/http/ballots.rs). The BBSC checks the posted counted list against the newest verified index of each verified leaf. No-chain `last_counts` is #61.

The BBSC keeps, per leaf, the list of that credential's ballot indices and the index of the latest one.

**Statuses are write-once** ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). A ballot is `pending` from submission. Core-API then posts exactly one final status: `verified`, `rejected(reason)`, or, under `last_counts` only, `skipped` (not verified because a newer ballot of the same leaf is already verified). The BBSC refuses any change to a final status. Which ballot counts is derived from the final statuses with the rule below. "Counted" and "superseded" are never stored.

| `revote_policy` | BBSC behavior | Ballot counted |
|---|---|---|
| `single` | Rejects a further submission from the same leaf **unless every earlier ballot of that leaf is `rejected`**, and always once the cap is reached | The leaf's `verified` ballot (at most one exists) |
| `last_counts` | Accepts until the cap is reached | The newest `verified` ballot of each leaf; the leaf's other ballots are *superseded* |

**A rejected ballot does not cost the vote, up to the ballot cap** ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). The BBSC counts every submission of a leaf, rejected ones included, against `max_ballots_per_leaf` (**Proposed** default: 10). Verification is asynchronous, so under `single` a voter whose ballot is still pending must wait for its flag before retrying. A ballot still pending, or rejected after the end time, cannot be retried; voters and self-pay clients should vote well before the end ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).

Re-votes are visible per credential on chain. A coercer who learns the credential can see an override, and one who holds the key can vote last, so re-voting resists coercion only weakly ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).

## 5. Verification and inclusion

> **Status:** 🚧 The [no-chain worker](../../src/workers/verifier.rs) wakes on committed intake and polls independently of the scheduler. Attempts can progress while another attempt is waiting for public keys. The worker reads pending indices from the mirror, verifies the committed bytes using [`protocol::fhe::verify_ballot`](../../protocol/src/fhe.rs), and flushes ready batches of final statuses under `single`. The worker documents the no-chain rejection codes. The [BBSC](../../contracts/src/BulletinBoard.sol) accepts operator verification batches in step 4. It enforces the verification deadline and timeout. [`encryption::check_inclusion`](../../wasm/encryption/src/lib.rs) reports included, mismatch or missing for the saved hash and requested leaf. The [CLI](../../cli/src/lib.rs) checks the no-chain log and reports the signed verdict. Browser and EVM worker integration follow.

**Core-API verification** (state `InProgress`, continuing in `Stopped`):
1. The chain indexer sees `BallotSubmitted(leaf, index, payload_hash, …)`.
2. Core fetches `ct` according to the storage strategy and checks `keccak256(ct) == payload_hash`.
3. Core safe-deserializes it with size and conformance limits ([data formats](data-formats.md)), then runs `verify_and_expand(crs, ek, metadata)` with the metadata rebuilt from the chain ID, the BBSC and the submitting leaf.
   - **[BS-25]** Core-API, verifiers and the CLI MUST refuse a ballot whose proof was made with another `ZkComputeLoad` than `Verify` ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) point 1) or with another PKEv2 hash configuration than the current one of the pinned TFHE-rs version (`V0_8_0` under TFHE-rs 1.8.1) ([review M1-4-06](../reviews/2026-10-22-m1-4-tfhe.md#m1-4-06-proof-settings-are-not-pinned)).
4. Core posts the final status, `verified` or `rejected(reason)`, to the BBSC in batches (`postVerification`), using its operator role.

When the ballot came through Core-API's bundler endpoint, step 3 already ran before forwarding, so step 4 can follow inclusion directly.

**Order and deadline** ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule)):
- Under `last_counts`, Core verifies each leaf's ballots from newest to oldest. Once one is verified, the leaf's older pending ballots are marked `skipped` without verification, each with the newer verified ballot's index as witness.
- **[BS-19]** Every ballot MUST have a final status within `verification_window_secs` after the end time. ✅ Both boards accept verification through the deadline. The scheduler moves a stopped attempt to `Finishing` once every status is final or calls `fail(verification_timeout)` if a ballot is still pending after the window ([`workers::scheduler`](../../src/workers/scheduler.rs), [BS-24]).
- **[BS-24]** If a ballot is still `pending` when the verification window ends, the BBSC MUST allow the operator's `fail()` from `Closed` with reason `verification_timeout` ([ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md)). ✅ Both boards accept this failure strictly after the deadline if a ballot is still pending. [BBSC tests](../../contracts/test/BulletinBoardFinishing.t.sol)

**Re-verification.** Before attesting the tally, every verifier repeats steps 2–3 for every ballot that can affect the counted list, and does not rely on Core's flags ([BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)). Anyone else can do the same with the CLI.

**Inclusion check by the voter (recorded-as-cast).**
- After inclusion, the client reads the BBSC record for its leaf from the chain, not through Core-API's API, and compares the stored `payload_hash` with the one it kept. It then shows the voter the result and, once Core has posted it, the ballot's status.
- In a browser, that read goes through the RPC endpoint the page uses, so a dishonest page or provider could fake it (security model T21). **[BS-20]** The client therefore MUST show the voter a **receipt**: the payload hash, the transaction hash and, on the aided path through Core-API, the signed submission receipt, in a form the voter can copy and look up with a block explorer or tool of their choice, for example `rayshomar-cli check-ballot` ([client obligations §5](client-obligations.md#5-receipts-and-inclusion)).

## 6. Staging and indexing in the Core DB
- Ballots relayed through Core-API are written to the DB as `staged` *before* forwarding, so a crash cannot lose them, and then follow `submitted → on_chain → verified / rejected / skipped`.
- Ballots that bypass Core (self-pay, third-party bundlers) are created directly as `on_chain` by the indexer.
- The DB is a cache of the BBSC ([P2](../overview.md#10-design-principles)); the indexer can rebuild it. See [db/Design.md](../../db/Design.md).

## 7. No-chain mode

> **Status:** 🚧 [`encryption::no_chain_submission`](../../wasm/encryption/src/lib.rs) builds the signed request using a client-provided signer. The [voter route](../../src/http/ballots.rs) checks eligibility, the signature and the ciphertext proof before submitting to [`DbBoard`](../../src/Design.md#7-bulletin-board-abstraction). The board rechecks authorization, phase, voting window, cap and `single` at append and returns the operator-signed receipt. The [CLI](../../cli/README.md) saves the commitment before submission and checks the receipt against the signed log ([BS-02], [BS-20]). Background verification and the status read are implemented for `single`. `last_counts` is #61.

For development and tests only ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
- The voter's client serializes the [signed request](../../wasm/encryption/src/lib.rs) as JSON for Core-API. It contains `ct`, the voter's Merkle proof and their SSK signature over `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))` ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md), untagged by exception in [data formats §3](data-formats.md#3-hashing-and-domain-separation), [DF-20]).
- Core-API performs the SAC + BBSC checks itself, verifies the proof, and appends an entry to the DB board ([data formats §6](data-formats.md#6-no-chain-board-entries)).
- Authorities' DKG messages and partials, and verifiers' attestations, carry their own signatures, which Core-API checks and stores ([DF-13]). Core-API serves the whole log, so clients verify it themselves ([DF-14]), and marks the election as a test election ([DF-15]).
- Core-API returns a signed receipt: entry sequence number, entry hash and board head hash.

## 8. Limits

> **Status:** 🚧 The no-chain voter route bounds the HTTP body and the decoded ciphertext before TFHE verification. The worker applies the same shape-specific limit through [`read_ballot`](../../protocol/src/fhe.rs). Swagger marks the limit provisional pending #66. The BBSC enforces [BS-22] and the BBSC part of [BS-23], with a **Proposed** 36,864-byte limit at the upper bound of the shape-based limit. The contract also refuses empty payloads. [Contract storage gas measurements](../../contracts/Design.md#81-bbsc-ballot-submission-measurements) show where the target chain's transaction limit can bind first. The PSC enforces the same voter cap and a separate authority allowance.

- **[BS-21]** Core-API MUST enforce a maximum payload size per ballot type and parameter set.
- **[BS-22]** The BBSC SHOULD enforce the same limit for `calldata` and `storage`.
- **[BS-23]** The BBSC MUST enforce `max_ballots_per_leaf` on every submission path: aided, self-pay and third-party bundlers ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). The PSC sponsors voter leaves up to the same cap; authority leaves have their own allowance ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
- Core-API's endpoint additionally applies rate limits per API key and per leaf. It does not log client IP addresses ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).

## 9. Open questions
- ❓ The value of `max_ballots_per_leaf` ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)), and the default of `verification_window_secs`, set by benchmarks ([BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule)).

Earlier open questions were settled in [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) and [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets).
