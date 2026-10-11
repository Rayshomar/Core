# Key Generation (DKG)

> **Status:** 📐 Interface designed · protocol: `insecure-dev` backend for development; production backend chosen before the first production election ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)) · **Scope:** creating the election keys in state `Starting` · **Last updated:** 2026-10-11
>
> Decisions: [ADR-0005](../adr/0005-pluggable-threshold-key-protocol.md) (pluggable, protocol TBD), [ADR-0006](../adr/0006-core-api-holds-one-key-share.md) (Core holds one share), [ADR-0004](../adr/0004-homomorphic-ballot-sanitization.md) (EvK needed), [ADR-0017](../adr/0017-key-holders-run-in-browser.md) (browser runtime), [ADR-0019](../adr/0019-passphrase-encrypted-share-backups.md) (share backups). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

This document defines **what** distributed key generation must produce and **how its messages flow** through the bulletin board. It does not fix the cryptographic protocol. The DKG module, Core-API and the BBSC are built against this interface, so a concrete protocol (a "backend") can be plugged in later.

---

## 1. Parties and parameters

| Input | Meaning |
|---|---|
| `session_id` | `keccak256("rayshomar/dkg/v1" ‖ chain_id ‖ bbsc_address)`, unique per attempt |
| `backend_id` | Which DKG backend is used (e.g. `zama-threshold/v1`, `insecure-dev/v1`); recorded on the BBSC |
| `tfhe_params` | TFHE parameter-set identifier (compute, compact-public-key and casting parameters) |
| `parties` | Ordered list of *n* key holders: the authorities plus Core-API, each with its index and SPK |
| `t` | Threshold, **2 ≤ t ≤ n** |
| `crs_max_bits` | Maximum number of plaintext bits per proven list, sized for the largest ballot |

Party indices are fixed by the order in the BBSC configuration. Core-API is always exactly one party ([ADR-0006](../adr/0006-core-api-holds-one-key-share.md)).

## 2. Outputs

| Output | Visibility | Use | Where it goes |
|---|---|---|---|
| **EK**: `CompactPublicKey` | Public | Voters encrypt ballots | BBSC per storage strategy; hash always on BBSC |
| **EvK**: `ServerKey`, including the casting key that expands compact lists | Public | Core and verifiers sanitize and tally | Off-chain DA (very large); hash and URI on BBSC |
| **CRS**: `CompactPkeCrs` | Public | Proving and verifying ballot ZK proofs | BBSC per storage strategy; hash on BBSC |
| **VKᵢ**: per-party verification data | Public | Verifying partial decryptions ([threshold decryption](threshold-decryption.md)) | BBSC |
| **Transcript hash** | Public | Binds all of the above to the messages exchanged | BBSC |
| **DSKᵢ** | Secret, party *i* only | Partial decryption | Party *i*'s device / Core's encrypted store |

Security requirements on any backend:
- No coalition of fewer than *t* parties MAY learn anything about the full DSK.
- No single party MAY know the CRS's secret randomness (trapdoor). Otherwise it could forge ballot proofs. CRS generation MUST therefore be part of the distributed ceremony or an equivalent multi-party setup.
- The public outputs MUST be verifiably derived from the published transcript. Each party checks this before accepting the outputs.
- The full DSK MUST NOT exist at any point, not even briefly at a dealer. This excludes the legacy "split the ClientKey with Shamir" plan.

## 3. Module interface

Authorities run the [DKG WASM module](../../wasm/Design.md) **in the browser** ([ADR-0017](../adr/0017-key-holders-run-in-browser.md)). Whether a production backend's key generation fits in a browser tab MUST be benchmarked; `rayshomar-cli` is the fallback runtime. The module and Core-API's key service expose the same round-based interface:

| Function | Input | Output |
|---|---|---|
| `dkg_init` | parameters (§1), own index, own SSK signer | `state`, round-0 message |
| `dkg_round` | `state`, all messages of round *r* addressed to this party | `state`, own message(s) for round *r + 1*, or `done` |
| `dkg_finalize` | `state` | `DSKᵢ` (sealed for storage), public outputs (§2), transcript hash |
| `dkg_blame` | `state` | List of parties that misbehaved, with evidence (backend-dependent ❓) |

The module performs no network I/O. The host (web app or CLI) fetches and posts messages.

## 4. Message transport

```mermaid
sequenceDiagram
    participant P as Key holder i (DKG module)
    participant B as BBSC
    participant C as Core-API (coordinator + key holder)
    C->>B: open DKG (session_id, backend, parties, t, deadline)
    P->>B: round 0: ephemeral encryption key, signed with SSK
    loop rounds 1..R
        P->>B: postDkgMessage(round, to, payload or hash + URI)
        C->>B: own messages (as one party)
        B-->>P: messages of this round (read from chain / via Core index)
        C->>B: close round when all messages are present or the deadline passes
    end
    P->>B: final: public outputs hash + signature
    C->>B: publish EK / EvK / CRS references and transcript hash
```

- Every message is `{session_id, round, from, to (broadcast or party j), payload, signature by from's SPK}`.
- **Point-to-point payloads MUST be encrypted to the recipient.** SPKs are signing keys (and WebAuthn keys cannot do key agreement), so in round 0 each party publishes a fresh **ephemeral encryption public key** signed with its SSK. Later private payloads are encrypted to that key (**Proposed:** X25519 + an AEAD).
- Large payloads follow the attempt's storage strategy ([ADR-0009](../adr/0009-configurable-ballot-data-storage.md)). With `offchain`, the sender uploads to IPFS itself ([ADR-0027](../adr/0027-ipfs-client-uploads.md)). The BBSC always stores the hash.
- Core-API indexes messages and MAY serve them to parties for convenience, but parties MUST check them against the on-chain hashes.
- Authority messages reach the BBSC through the aided path (SAC/PSC) with `role = authority` ([ADR-0026](../adr/0026-erc4337-infrastructure.md), [eligibility](eligibility.md)). Core-API posts its own messages with its operator key.

## 5. Coordination and failure
- Core-API opens the session, sets a deadline per round, and closes a round when every expected message is present or the deadline passes.
- If a round cannot complete (missing or invalid messages beyond what the backend tolerates), Core-API aborts the session. The attempt returns from `Starting` to `Ready` ([overview §8.3](../overview.md#83-starting)) with the blame output recorded.
- Before using the outputs, every party MUST check that the published EK, EvK and CRS hashes match what its own `dkg_finalize` produced.

## 6. Storing DSK shares
- **Authorities:**
  - The DKG module returns DSKᵢ sealed under a key the host provides. **Proposed:** a key derived through the WebAuthn PRF extension, so the share can be unlocked only with the authority's passkey.
  - The module also offers a **passphrase-encrypted backup export** (memory-hard key derivation + authenticated encryption, bound to `session_id` and party index), stored offline by the authority and deleted when the attempt ends ([ADR-0019](../adr/0019-passphrase-encrypted-share-backups.md)).
- **Core-API:** DSKᵢ is envelope-encrypted with a key-encryption key held in a pluggable secret backend outside the DB ([ADR-0028](../adr/0028-pluggable-secret-backends.md)). It is destroyed when the attempt reaches `Finished`, `Cancelled` or `Failed`.

## 7. Backends

| Backend | Description | Status |
|---|---|---|
| `zama-threshold` | Zama's open-sourced threshold key generation and decryption for TFHE (part of its Threshold KMS), including CRS generation | Candidate for production; license for commercial use to be verified |
| Own implementation | Built from the literature (e.g. IACR ePrint 2025/699) | Candidate for production |
| `insecure-dev` | One party generates a normal key and pretends to share it. For local development and tests **only**. | 📐 Accepted for development ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)) |

Requirements for `insecure-dev`:
- It MUST be compiled out of production builds.
- The BBSC records `backend_id`, so an election run with it is publicly identifiable.
- `rayshomar-cli verify` MUST flag it.

## 8. Open questions
Deferred until the production backend is chosen ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)):
- ❓ Round structure, blame handling and robustness when parties drop out.
- ❓ Whether the CRS is produced in the same ceremony or a separate, longer-lived one (reusable across elections with the same parameters).
- ❓ Key resharing when authorities change ([security model §6](../security-model.md#6-hardening-ideas-and-their-status)).
- ❓ Browser feasibility of key generation ([ADR-0017](../adr/0017-key-holders-run-in-browser.md)).
- ❓ Versioned format of the share backup file.
