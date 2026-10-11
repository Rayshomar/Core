# Ballot Submission

> **Status:** 📐 Designed · **Scope:** from an encrypted ballot on the voter's device to a verified ballot on the bulletin board · **Last updated:** 2026-10-11
>
> Decisions: [ADR-0009](../adr/0009-configurable-ballot-data-storage.md) (storage), [ADR-0010](../adr/0010-signature-schemes-p256-and-secp256k1.md) (signatures), [ADR-0012](../adr/0012-configurable-revoting-policy.md) (re-voting), [ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md) (rejections), [ADR-0040](../adr/0040-per-credential-ballot-cap.md) (ballot cap, verification order), [ADR-0042](../adr/0042-ballots-stay-on-chain.md) (ballots on chain), [ADR-0046](../adr/0046-revoting-coercion-limits.md) and [ADR-0047](../adr/0047-accepted-v1-limitations.md) (stated limits). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

There are two paths to the BBSC: **aided** (an ERC-4337 UserOp sponsored by the organizer) and **self-pay** (a normal transaction from the voter's wallet). Both produce the same ballot record and go through the same verification.

---

## 1. The ballot payload

The encryption module ([wasm/Design.md](../../wasm/Design.md)) produces:

| Field | Content |
|---|---|
| `ct` | A TFHE `ProvenCompactCiphertextList` holding the encoded entries ([ballot types](ballot-types.md)), with its ZK proof, safe-serialized ([data formats](data-formats.md)) |
| `metadata` | The bytes the proof is bound to (below) |
| `payload_hash` | `keccak256(serialized ct)` |

**Metadata binding.** The proof is built with `metadata`, and verification fails if any part differs:

```
metadata = abi.encode( "rayshomar/ballot/v1", chain_id, bbsc_address, eligibility_leaf )
```

This ties the ballot to one chain, one BBSC (and so one attempt), and one credential. Copying someone else's ciphertext and submitting it under another credential fails verification ([security model T2](../security-model.md#4-threats-and-mitigations)). In no-chain mode, `chain_id = 0` and `bbsc_address` is replaced by the attempt's board ID.

Requirements:
- The encryption module MUST check that the EK, the CRS and the ballot-type parameters it uses match the hashes on the BBSC before encrypting.
- The voter's client MUST keep `payload_hash` until it has confirmed inclusion (§5).
- Proofs are built with **`ZkComputeLoad::Verify`**: lighter proving on the voter's device, heavier verification on Core-API and verifiers. The setting is recorded in the BBSC configuration ([ADR-0031](../adr/0031-zk-compute-load-verify.md)).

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
    C->>BU: forward UserOp
    BU->>EP: handleOps
    EP->>SAC: validateUserOp (Merkle proof, signature, call data, nonce)
    EP->>PSC: validatePaymasterUserOp (known SAC, active BBSC, budget)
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
| `signature` | `abi.encode(role, kind, credential, weight, merkle_proof, sig)`; `sig` is raw ECDSA-P256, a WebAuthn assertion, or a secp256k1 signature over `userOpHash` |
| `paymasterAndData` | The PSC address plus its parameters |

`ballot_data` is always the full serialized `ct`: in calldata (also when the election's strategy is `offchain`) or in contract storage. Ballots never go to IPFS, so every party sees the same ballots ([ADR-0042](../adr/0042-ballots-stay-on-chain.md)).

### 2.2 What each contract MUST check
- **SAC:**
  - the Merkle proof of the leaf against the root it holds for the target BBSC;
  - the signature by the credential;
  - **that `callData` targets the BBSC's `submitBallot` (or, for `role = authority`, an authority function) with the same `leaf`**. Without this check, voter A could submit as voter B or call arbitrary contracts;
  - the nonce key equals `H(leaf)`.
- **PSC:** the sender is a known SAC, the call targets the active BBSC, the election's sponsorship budget is not exceeded, and the leaf is below the ballot cap.
- **BBSC:**
  - the caller is a registered SAC;
  - the attempt is `InProgress` and `block.timestamp` is inside the voting window;
  - the leaf has submitted fewer than `max_ballots_per_leaf` ballots in this attempt, rejected ones included ([ADR-0040](../adr/0040-per-credential-ballot-cap.md));
  - the re-voting policy (§4).

### 2.3 Bundler API keys
- Issued by Core-API through the Interface, scoped to one election and one credential, short-lived, and rate-limited.
- They gate access to Core-API's bundler endpoint. For now that endpoint pre-verifies ballots and forwards them to NaaS bundlers; Core-API will run its own bundler later ([ADR-0026](../adr/0026-erc4337-infrastructure.md)). Permissioned chains need a bundler provided by the chain operator until then. A voter MAY instead use any public bundler that supports the EntryPoint in use ([security model T9](../security-model.md#4-threats-and-mitigations)).

## 3. Self-pay path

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

The BBSC keeps, per leaf, the list of that credential's ballot indices and the index of the latest one.

| `revote_policy` | BBSC behavior | Ballot counted |
|---|---|---|
| `single` | Rejects a further submission from the same leaf **unless every earlier ballot of that leaf is `rejected`**, and always once the cap is reached | The leaf's verified ballot |
| `last_counts` | Accepts until the cap is reached; marks the earlier ballot *superseded* | The latest **verified** ballot of each leaf; if the latest is rejected, the previous verified one counts |

**A rejected ballot does not cost the vote, up to the ballot cap** ([ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md), [ADR-0040](../adr/0040-per-credential-ballot-cap.md)). The BBSC counts every submission of a leaf, rejected ones included, against `max_ballots_per_leaf` (**Proposed** default: 10). Verification is asynchronous, so under `single` a voter whose ballot is still pending must wait for its flag before retrying. A ballot still pending, or rejected after the end time, cannot be retried; voters and self-pay clients should vote well before the end ([ADR-0047](../adr/0047-accepted-v1-limitations.md)).

Re-votes are visible per credential on chain. A coercer who learns the credential can see an override, and one who holds the key can vote last, so re-voting resists coercion only weakly ([ADR-0046](../adr/0046-revoting-coercion-limits.md)).

## 5. Verification and inclusion

**Core-API verification** (state `InProgress`, continuing in `Stopped`):
1. The chain indexer sees `BallotSubmitted(leaf, index, payload_hash, …)`.
2. Core fetches `ct` according to the storage strategy and checks `keccak256(ct) == payload_hash`.
3. Core safe-deserializes it with size and conformance limits ([data formats](data-formats.md)), then runs `verify_and_expand(crs, ek, metadata)` with the metadata rebuilt from the chain ID, the BBSC and the submitting leaf.
4. Core posts `verified` or `rejected(reason)` to the BBSC in batches (`postVerification`), using its operator role.

When the ballot came through Core-API's bundler endpoint, step 3 already ran before forwarding, so step 4 can follow inclusion directly.

**Order and deadline** ([ADR-0040](../adr/0040-per-credential-ballot-cap.md)):
- Under `last_counts`, Core verifies each leaf's ballots from newest to oldest. Once one is verified, the leaf's older ballots are marked `superseded` without verification.
- Verification MUST finish within `verification_window` after the end time. **Proposed:** otherwise `fail()` is allowed with reason `verification_timeout`.

**Re-verification.** Before attesting the tally, every verifier repeats steps 2–3 for every ballot that can affect the counted list, and does not rely on Core's flags ([ADR-0033](../adr/0033-attestations-re-verify-every-ballot.md)). Anyone else can do the same with the CLI.

**Inclusion check by the voter (recorded-as-cast).** After inclusion the client reads the BBSC record for its leaf directly from the chain (not through Core-API) and compares the stored `payload_hash` with the one it kept. It then shows the voter the result and, once Core has posted it, the verification flag.

## 6. Staging and indexing in the Core DB
- Ballots relayed through Core-API are written to the DB as `staged` *before* forwarding, so a crash cannot lose them, and then follow `submitted → on_chain → verified / rejected / superseded`.
- Ballots that bypass Core (self-pay, third-party bundlers) are created directly as `on_chain` by the indexer.
- The DB is a cache of the BBSC ([P2](../overview.md#10-design-principles)); the indexer can rebuild it. See [db/Design.md](../../db/Design.md).

## 7. No-chain mode
For development and tests only ([ADR-0035](../adr/0035-no-chain-mode-for-tests-only.md)).
- The voter's client sends `ct` with an SSK signature over `keccak256(metadata ‖ payload_hash)` and their Merkle proof to Core-API.
- Core-API performs the SAC + BBSC checks itself, verifies the proof, and appends an entry to the DB board ([data formats §6](data-formats.md#6-no-chain-board-entries)).
- Core-API returns a signed receipt: entry sequence number, entry hash and board head hash.

## 8. Limits
- Core-API MUST enforce a maximum payload size per ballot type and parameter set. The BBSC SHOULD enforce the same limit for `calldata` and `storage`.
- The BBSC MUST enforce `max_ballots_per_leaf` on every submission path: aided, self-pay and third-party bundlers ([ADR-0040](../adr/0040-per-credential-ballot-cap.md)). The PSC's per-leaf sponsorship limit equals it.
- Core-API's endpoint additionally applies rate limits per API key and per leaf.

## 9. Open questions
- ❓ Values of `max_ballots_per_leaf` and `verification_window` ([ADR-0040](../adr/0040-per-credential-ballot-cap.md)).

Earlier open questions were settled in [ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md), [ADR-0027](../adr/0027-ipfs-client-uploads.md) and [ADR-0031](../adr/0031-zk-compute-load-verify.md).
