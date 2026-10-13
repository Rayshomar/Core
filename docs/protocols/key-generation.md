# Key Generation (DKG)

> **Status:** 📐 Interface designed · protocol: `insecure-dev` backend for development; production backend chosen before the first production election ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)) · **Scope:** creating the election keys in state `Starting` · **Last updated:** 2026-10-12
>
> Decisions: [ADR-0005](../adr/0005-pluggable-threshold-key-protocol.md) (pluggable, protocol TBD), [ADR-0006](../adr/0006-core-api-holds-one-key-share.md) (Core holds one share), [ADR-0004](../adr/0004-homomorphic-ballot-sanitization.md) (EvK needed), [ADR-0032](../adr/0032-native-key-holder-agent.md) (key-holder agent), [ADR-0019](../adr/0019-passphrase-encrypted-share-backups.md) (share backups), [ADR-0034](../adr/0034-authorities-approve-verifiers.md) (verifier set in the session), [ADR-0038](../adr/0038-dkg-abort-ends-attempt.md) (abort ends the attempt), [ADR-0049](../adr/0049-party-bound-calls-write-once-statuses.md) (leaf-bound messages), [ADR-0052](../adr/0052-chain-operators-and-sequencers.md) and [ADR-0053](../adr/0053-deadline-schedule.md) (submission and deadlines). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

This document defines **what** distributed key generation must produce and **how its messages flow** through the bulletin board. It does not fix the cryptographic protocol. The DKG module, Core-API and the BBSC are built against this interface, so a concrete protocol (a "backend") can be plugged in later.

---

## 1. Parties and parameters

| Input | Meaning |
|---|---|
| `session_id` | `keccak256("rayshomar/dkg/v1" ‖ chain_id ‖ bbsc_address)`, unique per attempt |
| `backend_id` | Which DKG backend is used (e.g. `zama-threshold/v1`, `insecure-dev/v1`); recorded on the BBSC |
| `tfhe_params` | TFHE parameter-set identifier (compute, compact-public-key and casting parameters) |
| `parties` | Ordered list of *n* key holders: the authorities plus Core-API, each with its index and SPK |
| `t` | Threshold, **2 ≤ t ≤ n**. ❓ The privacy actually achieved depends on the backend's corruption bound, which may be lower than *t* − 1 ([review SEC-07](../reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model)) |
| `crs_max_bits` | Maximum number of plaintext bits per proven list, sized for the largest ballot |
| `config_hash` | Hash of the whole BBSC configuration $\mathcal{P}$ ([data formats §3](data-formats.md#3-hashing-and-domain-separation)). Every authority approves it in round 0 ([ADR-0061](../adr/0061-authorities-approve-the-election-parameters.md)) |
| `verifiers`, `q`, `min_counted` | The tally verifier set (addresses), the number of attestations required (*q* ≥ 2) and the minimum number of counted ballots. Proposed by the Interface; every authority approves them in round 0 ([ADR-0034](../adr/0034-authorities-approve-verifiers.md), [ADR-0033](../adr/0033-attestations-re-verify-every-ballot.md)) |

Party indices are fixed by the order in the BBSC configuration. Core-API is always exactly one party ([ADR-0006](../adr/0006-core-api-holds-one-key-share.md)).

## 2. Outputs

| Output | Visibility | Use | Where it goes |
|---|---|---|---|
| **EK**: `CompactPublicKey` | Public | Voters encrypt ballots | BBSC per storage strategy; hash always on BBSC |
| **EvK**: `ServerKey`, including the casting key that expands compact lists | Public | Core and verifiers sanitize and tally | Off-chain DA (very large); hash and URI on BBSC |
| **CRS**: `CompactPkeCrs` | Public | Proving and verifying ballot ZK proofs | BBSC per storage strategy; hash on BBSC |
| **$\mathrm{VK}_k$**: per-party verification data | Public | Verifying partial decryptions ([threshold decryption](threshold-decryption.md)) | BBSC |
| **Transcript hash** | Public | Binds all of the above to the messages exchanged | BBSC |
| **$\mathrm{DSK}_k$** | Secret, party *k* only | Partial decryption | Party *k*'s key-holder agent ([ADR-0032](../adr/0032-native-key-holder-agent.md)) / Core's encrypted store |

Security requirements on any backend:
- A coalition of fewer than *t* parties MUST NOT be able to learn anything about the full DSK. ❓ The bound a backend actually achieves may be lower (§8).
- A single party MUST NOT be able to learn the CRS's secret randomness (trapdoor). Otherwise it could forge ballot proofs. CRS generation MUST therefore be part of the distributed ceremony or an equivalent multi-party setup.
- The public outputs MUST be verifiably derived from the published transcript. Each party checks this before accepting the outputs.
- The full DSK MUST NOT exist at any point, not even briefly at a dealer. This excludes the legacy "split the ClientKey with Shamir" plan.

## 3. Module interface

Authorities run the [DKG crate](../../wasm/Design.md) natively in their **key-holder agent** (`rayshomar-cli`), never in a page served by the Interface ([ADR-0032](../adr/0032-native-key-holder-agent.md)). The agent and Core-API's key service expose the same round-based interface:

| Function | Input | Output |
|---|---|---|
| `dkg_init` | parameters (§1), own index, own SSK signer | `state`, round-0 message (signs the session parameters, including the verifier set) |
| `dkg_round` | `state`, all messages of round *r* addressed to this party | `state`, own message(s) for round *r + 1*, or `done` |
| `dkg_finalize` | `state` | $\mathrm{DSK}_k$ (sealed for storage), public outputs (§2), transcript hash |
| `dkg_blame` | `state` | List of parties that misbehaved, with evidence (backend-dependent ❓) |

The crate performs no network I/O. The agent fetches and posts messages, reading the chain through an RPC endpoint the authority chooses ([ADR-0035](../adr/0035-no-chain-mode-for-tests-only.md)).

## 4. Message transport

```mermaid
sequenceDiagram
    participant P as Key holder k (agent)
    participant B as BBSC
    participant C as Core-API (coordinator + key holder)
    C->>B: open DKG (session_id, backend, parties, t, verifiers, q, deadline)
    P->>P: check own SPK in party list, show fingerprints, approve verifiers
    P->>B: round 0: ephemeral encryption key + session parameters, signed with SSK
    loop rounds 1..R
        P->>B: postDkgMessage(leaf, round, to, payload or hash + URI)
        C->>B: own messages (as one party)
        B-->>P: messages of this round (read from chain / via Core index)
        C->>B: close round when all messages are present or the deadline passes
    end
    P->>B: final: public outputs hash + signature
    C->>B: publish EK / EvK / CRS references and transcript hash
```

- Every message is `{session_id, round, from, to (broadcast or party j), payload, signature by from's SPK}`.
- **Before round 0**, each authority's agent MUST check that its own SPK is in the on-chain party list, and MUST show the SPK fingerprints of all parties so the authorities can compare them out of band ([ADR-0032](../adr/0032-native-key-holder-agent.md)). It MUST also show the election parameters $\mathcal{P}$ (ballot type and decoded parameters, voting window, re-voting policy, ballot cap, deadlines, labels), the verifier set, *q* and `min_counted`. Its round-0 message signs `config_hash` and the verifier parameters, and an authority that does not approve them does not join ([ADR-0034](../adr/0034-authorities-approve-verifiers.md), [ADR-0061](../adr/0061-authorities-approve-the-election-parameters.md)).
- **Point-to-point payloads MUST be encrypted to the recipient.** SPKs are signing keys (and WebAuthn keys cannot do key agreement), so in round 0 each party publishes a fresh **ephemeral encryption public key** signed with its SSK. Later private payloads are encrypted to that key (**Proposed:** X25519 + an AEAD).
- Large payloads follow the attempt's storage strategy ([ADR-0009](../adr/0009-configurable-ballot-data-storage.md)). With `offchain`, the sender uploads to IPFS itself ([ADR-0027](../adr/0027-ipfs-client-uploads.md)). The BBSC always stores the hash.
- Core-API indexes messages and MAY serve them to parties for convenience, but parties MUST check them against the on-chain hashes, read through an RPC endpoint they trust.
- Authority messages reach the BBSC through the aided path (SAC/PSC) with `role = authority`, signed by the agent ([ADR-0026](../adr/0026-erc4337-infrastructure.md), [ADR-0032](../adr/0032-native-key-holder-agent.md), [eligibility](eligibility.md)). Core-API posts its own messages with its operator key.
  - Each call carries the authority's leaf, and the BBSC records the message under that leaf's party index ([ADR-0049](../adr/0049-party-bound-calls-write-once-statuses.md)).
  - The PSC sponsors each authority's messages up to the backend's count per party ([ADR-0051](../adr/0051-paymaster-checks-bbsc-state.md)).
  - The agent MUST submit through a bundler its operator chooses, with fallbacks, and not only through Core-API's endpoint ([ADR-0052](../adr/0052-chain-operators-and-sequencers.md)).

## 5. Coordination and failure
- Core-API opens the session, sets a deadline per round (`dkg_round_secs`, longer than the chain's forced-inclusion delay; [ADR-0052](../adr/0052-chain-operators-and-sequencers.md), [ADR-0053](../adr/0053-deadline-schedule.md)), and closes a round when every expected message is present or the deadline passes.
- If a round cannot complete (missing or invalid messages beyond what the backend tolerates, or an authority that does not approve the session parameters), Core-API aborts the session and calls `abort(reason)` on the BBSC. The attempt becomes `Failed` with the blame output recorded, and the election may open a new attempt ([ADR-0038](../adr/0038-dkg-abort-ends-attempt.md), [overview §8.3](../overview.md#83-starting)). Each attempt has exactly one DKG session.
- Every authority MUST take part in every round before its deadline. The design accepts that a dropout fails the attempt; an unattended agent mode stays **Proposed**, and the production backend is not required to tolerate dropouts ([ADR-0047](../adr/0047-accepted-v1-limitations.md)).
- Before using the outputs, every party MUST check that the published EK, EvK and CRS hashes match what its own `dkg_finalize` produced.

## 6. Storing DSK shares
- **Authorities:**
  - The agent keeps $\mathrm{DSK}_k$ sealed in its own encrypted keystore ([ADR-0032](../adr/0032-native-key-holder-agent.md)). **Proposed:** unlocked with a passphrase, the operating system's keychain or a hardware key.
  - The module also offers a **passphrase-encrypted backup export** (memory-hard key derivation + authenticated encryption, bound to `session_id` and party index), stored offline by the authority and deleted when the attempt ends ([ADR-0019](../adr/0019-passphrase-encrypted-share-backups.md)).
- **Core-API:** $\mathrm{DSK}_k$ is envelope-encrypted with a key-encryption key held in a pluggable secret backend outside the DB ([ADR-0028](../adr/0028-pluggable-secret-backends.md)). It is never included in DB backups and is destroyed when the attempt reaches `Finished`, `Cancelled` or `Failed` ([ADR-0045](../adr/0045-key-material-excluded-from-backups.md)).

## 7. Backends

| Backend | Description | Status |
|---|---|---|
| `zama-threshold` | Zama's open-sourced threshold key generation and decryption for TFHE (part of its Threshold KMS), including CRS generation. Runs as server nodes; for fewer than about 18 parties it tolerates fewer than *n*/3 corrupt parties | Candidate for production; license for commercial use to be verified |
| Own implementation | Built from the literature (e.g. IACR ePrint 2025/699) | Candidate for production |
| `insecure-dev` | One party generates a normal key and pretends to share it. For local development and tests **only**. | 📐 Accepted for development ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)) |

Requirements for `insecure-dev`:
- It MUST be compiled out of production builds.
- The BBSC records `backend_id`, so an election run with it is publicly identifiable.
- `rayshomar-cli verify` MUST flag it, and MUST check every `backend_id` against the signed release manifest and re-verify the DKG transcript with the declared backend ([ADR-0044](../adr/0044-signed-release-manifest.md)). Key-holder agents MUST refuse a backend not in the manifest.

## 8. Open questions
Deferred until the production backend is chosen ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)):
- ❓ Round structure, blame handling and robustness when parties drop out.
- ❓ Whether the CRS is produced in the same ceremony or a separate, longer-lived one (reusable across elections with the same parameters).
- ❓ Key resharing when authorities change ([security model §6](../security-model.md#6-hardening-ideas-and-their-status)).
- ❓ How the backend's corruption bound and decryption quorum map onto *t* ([review SEC-07](../reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model)).
- ❓ Commercial use of TFHE-rs itself requires Zama's patent license, not only the KMS; to be settled before commercial launch ([review FEAS-01](../reviews/2026-10-11-security-ux-review.md#feas-01-commercial-use-of-tfhe-rs-needs-a-patent-license)).
- ❓ Versioned format of the share backup file.

Not tied to the backend:
- ❓ **Post-quantum encryption of point-to-point payloads.** They are published, so X25519 alone exposes the share material, and then every ballot, to a future quantum computer ("harvest now, decrypt later", [security model T33](../security-model.md#4-threats-and-mitigations)). Research item: a hybrid such as X25519 + ML-KEM-768 ([ADR-0060](../adr/0060-properties-and-limits-from-the-paper.md), [paper-alignment review D1](../reviews/2026-10-12-paper-alignment-review.md#d1-harvest-now-decrypt-later-on-the-dkg-transport)).
