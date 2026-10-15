# Data Formats

> **Status:** 📐 Designed · **Scope:** serialization, hashing, identifiers and large-data references used across all parts · **Last updated:** 2026-10-15
>
> Decisions: [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) (no-chain board), [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) (storage strategies, IPFS, ballots on chain, pinning and archive), [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) (registration message), [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) (release manifest). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `DF-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

---

## 1. Principles
- **One canonical byte form per object.** Hashes are computed over it, and every part (WASM, Core-API, CLI, contracts) produces and accepts exactly that form.
- **Everything is versioned.** Domain tags carry `/vN`; the BBSC records the protocol version, the TFHE-rs version and parameter set, and the WASM module hashes for its attempt.
- **Untrusted input is size-limited before it is parsed.**

## 2. TFHE objects

**[DF-01]** TFHE objects (EK, EvK, CRS, ballot lists, cipher tally, DSK shares) MUST be serialized with TFHE-rs's **safe serialization** (`tfhe::safe_serialization` in Rust, the `safe_serialize` / `safe_deserialize` methods in the JS API):

- it embeds a type and version header, so objects remain readable across TFHE-rs versions;
- deserialization takes a **size limit** and fails safely above it;
- for ciphertext lists, **conformant deserialization** additionally checks the object against expected parameters (parameter set, number and types of entries) before use.

Requirements:
- **[DF-02]** Core-API and the CLI MUST deserialize every TFHE object received from outside with a size limit.
- **[DF-03]** Core-API and the CLI MUST deserialize every ballot with conformance parameters derived from the ballot type ([ballot types](ballot-types.md)).
- **[DF-04]** The raw `bincode` serialization used by the removed legacy prototype ([src/Design.md §12](../../src/Design.md#12-legacy-prototype-in-src)) MUST NOT be used for new data.
- Concrete size limits per object type are set during implementation, once parameters are fixed and sizes measured.

## 3. Hashing and domain separation

The hash function is **keccak256** everywhere data is referenced on chain, so contracts can verify it cheaply. Every hashed message starts with a domain tag:

| Tag | Used for | Defined in |
|---|---|---|
| `rayshomar/register/v1` | Registration message signed as proof of possession; bound to the attempt ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)) | [eligibility](eligibility.md#2-registration-state-ready) |
| `rayshomar/replace/v1` (**Proposed**) | Authorization of a credential replacement, signed by the currently registered credential ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)) | [eligibility](eligibility.md#2-registration-state-ready) |
| *(OpenZeppelin standard leaf, no tag)* | Eligibility leaves | [eligibility](eligibility.md#3-the-eligibility-tree-state-starting) |
| `rayshomar/ballot/v1` | ZK proof metadata of a ballot | [ballot submission](ballot-submission.md#1-the-ballot-payload) |
| `rayshomar/dkg/v1` | DKG session ID | [key generation](key-generation.md#1-parties-and-parameters) |
| `rayshomar/board/v1` | No-chain board entries | §6 |
| `rayshomar/config/v1` | `config_hash`, the hash of the BBSC configuration that authorities sign in DKG round 0 ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)); **Proposed** encoding: `abi.encode` of the configuration struct | [key generation](key-generation.md#4-message-transport) |
| `rayshomar/receipt/v1` | Submission receipt signed by Core-API's operator key: `user_op_hash ‖ bbsc_address ‖ received_at` ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) | [ballot submission](ballot-submission.md#2-aided-path-erc-4337) |

**Exception:** WASM artifacts are identified by their **SHA-256** digest, so the same value works for browser Subresource Integrity (`integrity="sha256-…"`) and for the BBSC record. The maintainers' signed **release manifest** lists the approved digests ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest); format ❓).

Payload hashes are always taken over the exact serialized bytes (`payload_hash = keccak256(bytes)`).

## 4. Large data and blob references

Large objects are stored according to the attempt's strategy ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)). The BBSC refers to each of them with a **BlobRef**:

| Field | Type | Meaning |
|---|---|---|
| `strategy` | `uint8` | `1` calldata/event, `2` contract storage, `3` off-chain DA |
| `hash` | `bytes32` | keccak256 of the serialized bytes (always present) |
| `size` | `uint64` | Byte length |
| `uri` | `string` | For off-chain: `ipfs://<CID>` ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)); empty otherwise |

For `calldata`, the bytes are located through the event that carries them (transaction hash and log index, kept by Core's indexer). For `storage`, they are read from the BBSC directly.

| Object | Relative size | Allowed strategies |
|---|---|---|
| Ballot (`ProvenCompactCiphertextList`) | Kilobytes; grows with entries | `calldata` or `storage` only; with an `offchain` election, ballots use `calldata` ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| EK | Medium (parameter-dependent) | any |
| CRS | Medium to large (grows with `crs_max_bits`) | any; off-chain recommended on L1 |
| **EvK** | **Very large** (tens to hundreds of MB, parameter- and compression-dependent) | **off-chain only** |
| DKG messages | Backend-dependent | any |
| Eligibility leaf list | ~100 bytes × participants | any |
| Registration statistics ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)) | Small | any |
| Cipher tally | Small to medium | any |
| Partial decryptions + proofs | Small to medium (backend-dependent) | any |
| Result | Small | storage |

**[DF-05]** Every consumer MUST check `keccak256(bytes) == hash` before using fetched bytes.

**[DF-06]** Before a step uses an off-chain object, its availability MUST be checked ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)): a DKG message that cannot be fetched counts as missing for its round, keys that cannot be fetched block `unlock()`, and verifiers do not attest a tally or result whose inputs they cannot fetch.

Off-chain objects stay available beyond Core-API's own pinning ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)):
- verifiers pin every object they fetch for attestation;
- when an attempt reaches a terminal state after deployment, Core-API exports and pins an **archive** of every off-chain object its BBSC references (**Proposed:** IPFS's CAR format). Each object in it is checked against its BlobRef hash, so the archive needs no on-chain reference.

## 5. API and identifier conventions
- **JSON over HTTP** (Core-API). Hashes, addresses, public keys and signatures are `0x`-prefixed lowercase hex; addresses MAY use EIP-55 checksums. Large binary objects are transferred as `application/octet-stream` or referenced by URI, never embedded in JSON.
- **Time:** Unix seconds, UTC. On chain, `block.timestamp` is authoritative.
- **Identifiers:**

| Identifier | Format |
|---|---|
| `election_id`, `attempt_id`, other Core-internal IDs | UUID (**Proposed:** v7, time-ordered) |
| External IDs from the Interface (election, voter, authority, organization) | Opaque strings, at most 128 characters, never PII ([P1](../overview.md#10-design-principles)) |
| `chain_id` | EIP-155 chain ID; `0` in no-chain mode |
| `core_instance_id` | Configured per Core deployment, so registration messages from different Core deployments can't collide |

## 6. No-chain board entries

In no-chain mode, which is for development and tests only ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)), the bulletin board is an append-only, hash-chained log in the Core DB ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)):

| Field | Meaning |
|---|---|
| `seq` | 0, 1, 2, … per attempt |
| `prev_hash` | `entry_hash` of entry `seq − 1` (zero for the first) |
| `kind` | The BBSC event it replaces (config, ballot, verification, DKG message, tally, partial, result, transition) |
| `payload` | ABI-encoded fields of that event, with BlobRefs for large data |
| `timestamp` | Core's clock |
| `entry_hash` | `keccak256(abi.encode("rayshomar/board/v1", seq, prev_hash, kind, payload, timestamp))` |
| `signature` | Core's operator key over `entry_hash` (secp256k1, EIP-191) |

- Core returns `(seq, entry_hash, head_hash)` as a signed receipt for every submission.
- Anyone given the log can verify the chain of hashes and signatures.
- **Proposed:** periodically anchor the head hash on a public chain, so later rewriting would be detectable.

## 7. Open questions
Deferred to implementation:
- ❓ Size limits per object type (§2).
- ❓ Compressed EvK format (depends on the production key backend).
- ❓ Whether the board in no-chain mode should also be signed by authorities.
- ❓ Which IPFS pinning services Core and clients use.
- ❓ Format and signing scheme of the release manifest ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).
