# Key Generation (DKG)

> **Status:** 🚧 Signed rounds, HPKE and development key generation implemented in the crate · protocol: `insecure-dev` for development; production backend chosen before the first production election ([BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend)) · **Scope:** creating the election keys in state `Starting` · **Last updated:** 2026-12-03
>
> Decisions: [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization) (EvK needed), [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) (pluggable, protocol TBD), [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share) (Core holds one share), [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent) (key-holder agent, share backups), [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) (submission routes), [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) (leaf-bound messages), [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) (abort ends the attempt), [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule) (deadlines), [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) (parameters and verifier set approved in the session), [ADR-0065](../adr/0065-canonical-encodings.md) (`config_hash` encoding), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) (HPKE transport, `insecure-dev`, share storage), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md) (unattended mode deferred), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md) (`session_id` encoding). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `KG-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

This document defines **what** distributed key generation must produce and **how its messages flow** through the bulletin board. It does not fix the cryptographic protocol. The DKG module, Core-API and the BBSC are built against this interface, so a concrete protocol (a "backend") can be plugged in later.

---

## 1. Parties and parameters

| Input | Meaning |
|---|---|
| `session_id` | `keccak256(abi.encode("rayshomar/dkg/v1", uint256 chain_id, address bbsc))`, unique per attempt; in no-chain mode `chain_id = 0` and `bbsc` is the board ID ([data formats §3, §5](data-formats.md#3-hashing-and-domain-separation), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)) |
| `backend_id` | Which DKG backend is used (e.g. `zama-threshold/v1`, `insecure-dev/v1`); recorded on the BBSC |
| `tfhe_params` | TFHE parameter-set identifier (compute, compact-public-key and casting parameters). **Proposed** text form: the compute set's name, then `/vN` for the three sets under the pinned TFHE-rs version, e.g. `message_2_carry_2_ks_pbs_tuniform_2m128/v1` for the sets of [src/Design.md §12](../../src/Design.md#12-legacy-prototype-in-src) under TFHE-rs 1.8.1: `V1_8_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, `V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2` and `V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2`, named by version because TFHE-rs's unversioned aliases move to newer sets in each release (`protocol::fhe::TfheParams`) |
| `parties` | Ordered list of *n* key holders: the authorities plus Core-API, each with its index and SPK |
| `t` | Threshold, **2 ≤ t ≤ n**. ❓ The privacy actually achieved depends on the backend's corruption bound, which may be lower than *t* − 1 ([review SEC-07](../reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model)) |
| `crs_max_bits` | Maximum number of plaintext bits per proven list, sized for the largest ballot: the message bits of every block of its shape, 2 per block with `message_2` parameters (`protocol::fhe::crs_max_bits`) |
| `config_hash` | Hash of the BBSC configuration $\mathcal{P}$ with the party list and *t* ([DF-07] in [data formats §3](data-formats.md#3-hashing-and-domain-separation)). Every authority approves it in round 0 ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)) |
| `verifiers`, `q`, `min_counted` | The tally verifier set (addresses), the number of attestations required (*q* ≥ 2) and the minimum number of counted ballots. Proposed by the Interface; every authority approves them in round 0 ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)) |

Party indices are fixed by the order in the BBSC configuration. Core-API is always exactly one party ([BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share)).

## 2. Outputs

| Output | Visibility | Use | Where it goes |
|---|---|---|---|
| **EK**: `CompactPublicKey` | Public | Voters encrypt ballots | BBSC per storage strategy; hash always on BBSC |
| **EvK**: `ServerKey`, including the casting key that expands compact lists | Public | Core and verifiers sanitize and tally | Off-chain DA (very large); hash and URI on BBSC |
| **CRS**: `CompactPkeCrs` | Public | Proving and verifying ballot ZK proofs | BBSC per storage strategy; hash on BBSC |
| **$\mathrm{VK}_k$**: per-party verification data | Public | Verifying partial decryptions ([threshold decryption](threshold-decryption.md)) | BBSC |
| **Transcript hash** | Public | Binds all of the above to the messages exchanged | BBSC |
| **$\mathrm{DSK}_k$** | Secret, party *k* only | Partial decryption | Party *k*'s key-holder agent ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)) / Core's encrypted store |

Security requirements on any backend:
- **[KG-01]** A coalition of fewer than *t* parties MUST NOT be able to learn anything about the full DSK. ❓ The bound a backend actually achieves may be lower (§8).
- **[KG-02]** A single party MUST NOT be able to learn the CRS's secret randomness (trapdoor). Otherwise it could forge ballot proofs.
- **[KG-03]** CRS generation MUST therefore be part of the distributed ceremony or an equivalent multi-party setup.
- **[KG-04]** The public outputs MUST be verifiably derived from the published transcript. Each party checks this before accepting the outputs.
- **[KG-05]** The full DSK MUST NOT exist at any point, not even briefly at a dealer. This excludes the legacy "split the ClientKey with Shamir" plan.

## 3. Module interface

> **Status:** 🚧 [The crate](../../wasm/dkg/src/lib.rs) implements initialization, round advancement, backend-owned restart state, a shared finalization result and blame for conflicting signed messages, with [finalization](../../wasm/dkg/src/insecure_dev.rs) for `insecure-dev/v1`. Core-API runs its own party, advances authenticated rounds and finalizes published outputs on the no-chain board. The [native agent](../../cli/src/agent.rs) runs the authority side and resumes from encrypted state.

Authorities run the [DKG crate](../../wasm/Design.md#5-module-dkg) natively in their [**key-holder agent**](../../cli/Design.md#2-key-holder-agent) (`rayshomar-cli`), never in a page served by the Interface ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)). The agent and Core-API's key service expose the same round-based interface:

| Function | Input | Output |
|---|---|---|
| `dkg_init` | parameters (§1), own index, own SSK signer | `state`, round-0 message (signs the session parameters, including the verifier set) |
| `dkg_round` | `state`, all messages of round *r* addressed to this party | `state`, own message(s) for round *r + 1*, or `done` |
| `dkg_finalize` | `state` | $\mathrm{DSK}_k$ (sealed for storage), public outputs (§2), transcript hash |
| `dkg_blame` | `state` | List of parties that misbehaved, with evidence (backend-dependent ❓) |

The crate performs no network I/O. The agent fetches and posts messages, reading the chain through an RPC endpoint the authority chooses ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

Each backend supplies its round count, destination and size limit for each message slot. The crate checks the size before hashing, decoding or opening HPKE, then verifies the complete inbox addressed to the local party in sender and recipient order. A snapshot includes the party's ephemeral private key, backend-owned private state and messages it already signed, so the host stores it in authenticated encrypted storage and can republish those messages after restarting. The development dealer gives its EvK bytes to the host's IPFS uploader before signing a broadcast containing only its off-chain reference. Every party verifies the fetched EvK size and hash before finalization.

## 4. Message transport

> **Status:** 🚧 [KG-08], [KG-09] and [KG-19] have crate coverage for signed approvals, session and route checks, and encrypted dealer shares. Core checks the signed no-chain history, the committed size and hash of inline or fetched payloads, and ceremony signatures in every expected slot ([KG-10], [DF-05], [DF-06]). The [native agent](../../cli/src/agent.rs) reviews and signs the configuration, authenticates the no-chain rounds and checks the published keys. EVM transport is pending (#52).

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
- **[KG-06]** **Before round 0**, each authority's agent MUST check that its own SPK is in the on-chain party list ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
- **[KG-07]** **Before round 0**, each authority's agent MUST show the SPK fingerprints of all parties so the authorities can compare them out of band ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
  The fingerprint is `rayshomar/spk-fingerprint/v1` of [data formats §3](data-formats.md#3-hashing-and-domain-separation): 32 hex digits, all of which the authorities compare ([ADR-0072](../adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)).
- **[KG-08]** **Before round 0**, each authority's agent MUST also show the election parameters $\mathcal{P}$ (ballot type and decoded parameters, voting window, re-voting policy, ballot cap, deadlines, labels), the verifier set, *q* and `min_counted`. Its round-0 message signs `config_hash` and the verifier parameters, and an authority that does not approve them does not join ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)).
- **[KG-09]** **Point-to-point payloads MUST be encrypted to the recipient.** SPKs are signing keys (and WebAuthn keys cannot do key agreement), so in round 0 each party publishes a fresh **ephemeral encryption public key** signed with its SSK. Later private payloads are encrypted to that key with HPKE ([DF-08] in [data formats §7](data-formats.md#7-encryption-to-a-party-and-sealed-secrets)).
- **[KG-19]** The HPKE `info` of a point-to-point payload MUST bind `session_id`, the round and the recipient ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)).
- Large payloads follow the attempt's storage strategy ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)). With `offchain`, the sender uploads to IPFS itself ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)). The BBSC always stores the hash.
- Core-API indexes messages and MAY serve them to parties for convenience, but **[KG-10]** parties MUST check them against the on-chain hashes, read through an RPC endpoint they trust.
- Authority messages reach the BBSC through the aided path (SAC/PSC) with `role = authority`, signed by the agent ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent), [eligibility](eligibility.md)). Core-API posts its own messages with its operator key.
  - Each call carries the authority's leaf, and the BBSC records the message under that leaf's party index ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
  - The PSC sponsors each authority's messages up to the backend's count per party ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
  - **[KG-11]** The agent MUST submit through a bundler its operator chooses, with fallbacks, and not only through Core-API's endpoint ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

## 5. Coordination and failure

> **Status:** 🚧 [The DKG crate](../../wasm/dkg/src/lib.rs) checks the published EK, EvK and CRS hashes independently ([KG-13]). Core opens and closes signed no-chain rounds using the board clock and frozen duration, and aborts attempts with incomplete rounds after the deadline ([KG-12]). It records authenticated equivocation when the evidence is available. The no-chain coordinator publishes the transcript and key references, compares them to its local outputs, and unlocks after checking availability and committing its share. Board coordination on EVM (#52) is pending.

- Core-API opens the session, sets a deadline per round (`dkg_round_secs`, longer than the chain's forced-inclusion delay; [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule)), and closes a round when every expected message is present or the deadline passes.
- If a round cannot complete (missing or invalid messages beyond what the backend tolerates, or an authority that does not approve the session parameters), Core-API aborts the session and calls `abort(reason)` on the BBSC. The attempt becomes `Failed` with the blame output recorded, and the election may open a new attempt ([BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [overview §8.3](../overview.md#83-starting)). Each attempt has exactly one DKG session.
- Core gives round artifact I/O a shared work budget. It runs transfers concurrently within a bounded batch, commits successful Core posts, and reuses authenticated off-chain slots in later ticks of the same signed round. At startup Core reconciles board phases and initializes missing boards. The scheduler resumes Starting ceremonies independently of other election deadlines.
- A signed transcript or key commitment that disagrees with Core's finalized outputs, incompatible key parameters, or loss of both recovery secrets aborts the ceremony and destroys any remaining DKG secrets. A temporary storage outage keeps the attempt in Starting so Core can check the same publication again.
- **[KG-12]** Every authority MUST take part in every round before its deadline. The design accepts that a dropout fails the attempt. The agent runs all rounds on its own once the authority has approved round 0; a fully unattended mode is deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)), and the production backend is not required to tolerate dropouts ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- **[KG-13]** Before using the outputs, every party MUST check that the published EK, EvK and CRS hashes match what its own `dkg_finalize` produced.

## 6. Storing DSK shares

> **Status:** 🚧 DKG finalization returns a passphrase-sealed share in the [shared envelope](data-formats.md#7-encryption-to-a-party-and-sealed-secrets). [Core's custody boundary](../../src/dkg/custody.rs) stores a finalized local share and restart state for no-chain attempts and the lifecycle shreds them at termination. The no-chain coordinator commits restart state before posting Core’s signed messages and persists its finalized share before unlocking. The CLI keystore and authority share backups follow.

- **Authorities:**
  - The agent keeps $\mathrm{DSK}_k$ sealed in its own encrypted keystore ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)). It is unlocked with a passphrase; the operating system's keychain comes later, and a hardware key stays **Proposed** ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)).
  - The module also offers a **passphrase-encrypted backup export**, stored offline by the authority and deleted when the attempt ends ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
  - **[KG-20]** A share backup MUST use the sealed-secret envelope ([DF-09] in [data formats §7](data-formats.md#7-encryption-to-a-party-and-sealed-secrets)) with `session_id`, the party index and `backend_id` as associated data ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)).
- **Core-API** envelope-encrypts its local share with a key-encryption key held in a pluggable secret backend outside the DB. The wrap binds the share to the attempt, session, Core's party index and backend. Any local restart state that could recover the share is wrapped in the same backup-excluded schema and deleted when the share is durably stored. When Core records `Finished`, `Cancelled` or `Failed`, it destroys the share and removes any remaining restart state. [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share) · [ADR-0066](../adr/0066-cryptographic-building-blocks.md) · [Backup and restore instructions](../../db/README.md#5-backups)

## 7. Backends

| Backend | Description | Status |
|---|---|---|
| `zama-threshold` | Zama's open-sourced threshold key generation and decryption for TFHE (part of its Threshold KMS), including CRS generation. Runs as server nodes; for fewer than about 18 parties it tolerates fewer than *n*/3 corrupt parties | Candidate for production; license for commercial use to be verified |
| Own implementation | Built from the literature (e.g. IACR ePrint 2025/699) | Candidate for production |
| `insecure-dev/v1` | Core-API deals an ordinary key and Shamir-splits the key that unlocks it (below). For local development and tests **only**. | 🚧 Native [key generation](../../wasm/dkg/src/insecure_dev.rs), [tally decryption](threshold-decryption.md#11-development-proof) and the [release gate](../../scripts/release-features.sh) are implemented ([KG-14]). Core-API runs the native coordinator on explicit development opt-in. Core and the native agent use this backend for no-chain tallies. The [verifier](../../cli/src/agent/verifier.rs) flags this backend, checks the signed development manifest and reconstructs the public transcript and outputs without a party snapshot ([KG-15]–[KG-17]). |

**How `insecure-dev` works** ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)). Core-API is the dealer. It generates an ordinary TFHE key and CRS, encrypts the client key under a random key *K* and publishes the encrypted client key with the public outputs. It Shamir-splits *K* (*t* of *n*) and sends each party its share, HPKE-encrypted ([KG-19]). A party's "partial" is its share of *K* with its signature; `combine` rebuilds *K* from *t* partials and decrypts. Recovering *K* from the shares requires *t* partials. Combining exposes the whole key, which the dealer knows from the start. The backend therefore deliberately breaks P3 and KG-01–KG-05, and it is acceptable only because it is never released. With it, and only with it, *q* = 1 is allowed ([TD-02]).

Round 0 contains every signed approval. In round 1, Core (party *n*) signs a broadcast and one HPKE ciphertext per party, including itself. The broadcast contains the serialized EK, the ABI-encoded EvK reference, the serialized CRS and the encrypted client key in that order. A big-endian `uint32` byte length precedes each field. One 32-byte share commitment per party follows, in party-index order. The EvK reference is `abi.encode(evk_ref)`, where `evk_ref` is the [`BlobRef`](data-formats.md#4-large-data-and-blob-references) tuple `(uint8 strategy, bytes32 hash, uint64 size, string uri)` with `strategy = 3` and a bare `ipfs://<CID>` URI. Finalization checks the fetched bytes against the exact byte length and Keccak-256 hash in that signed reference. The serialized EK, fetched EvK, CRS and client key use the bounded versioned format of [data formats §2](data-formats.md#2-tfhe-objects). The encrypted client key is a 24-byte nonce followed by the XChaCha20-Poly1305 ciphertext and tag, with `abi.encode("rayshomar/insecure-dev/client-key/v1", bytes32 session_id)` as associated data.

The 32-byte key *K* and each share are sixteen big-endian field elements in GF(2¹⁶), using the reduction polynomial $x^{16} + x^{12} + x^3 + x + 1$. The evaluation point is the one-based party index. A party checks its HPKE plaintext against its commitment, `keccak256(abi.encode("rayshomar/insecure-dev/share/v1", bytes32 session_id, uint16 party, bytes32 share))`. Its public verification data is `abi.encode(bytes32 session_id, uint16 party, uint8 kind, bytes credential, bytes32 commitment)`, using the signing credential from its round-0 party entry.

The public transcript hash is `keccak256(abi.encode("rayshomar/insecure-dev/transcript/v1", bytes32 session_id, bytes32[] approvals, bytes32 dealer_payload_hash))`. The approvals are the round-0 message signing digests in ascending sender order, and `dealer_payload_hash` is the Keccak-256 digest of the exact round-1 broadcast payload. Parties verify signatures before computing the transcript. The broadcast commitments bind the shares without including recipient-specific HPKE ciphertexts in the common transcript.

Requirements for `insecure-dev`:
- **[KG-14]** It MUST be compiled out of production builds.
- The BBSC records `backend_id`, so an election run with it is publicly identifiable.
- **[KG-15]** `rayshomar-cli verify` MUST flag it ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).
- **[KG-16]** `rayshomar-cli verify` MUST check every `backend_id` against the signed release manifest ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).
- **[KG-17]** `rayshomar-cli verify` MUST re-verify the DKG transcript with the declared backend ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).
- **[KG-18]** Key-holder agents MUST refuse a backend not in the manifest.

## 8. Open questions
Deferred until the production backend is chosen ([BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend)):
- ❓ Round structure, blame handling and robustness when parties drop out.
- ❓ Whether the CRS is produced in the same ceremony or a separate, longer-lived one (reusable across elections with the same parameters).
- ❓ Key resharing when authorities change ([security model §6](../security-model.md#6-hardening-ideas-and-their-status)).
- ❓ How the backend's corruption bound and decryption quorum map onto *t* ([review SEC-07](../reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model)).
- ❓ Commercial use of TFHE-rs itself requires Zama's patent license, not only the KMS; to be settled before commercial launch ([review FEAS-01](../reviews/2026-10-11-security-ux-review.md#feas-01-commercial-use-of-tfhe-rs-needs-a-patent-license)).

Not tied to the backend:
- ❓ **Post-quantum encryption of point-to-point payloads.** They are published, so X25519 alone exposes the share material, and then every ballot, to a future quantum computer ("harvest now, decrypt later", [security model T33](../security-model.md#4-threats-and-mitigations)). Research item: a hybrid such as X25519 + ML-KEM-768 ([BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [paper-alignment review D1](../reviews/2026-10-12-paper-alignment-review.md#d1-harvest-now-decrypt-later-on-the-dkg-transport)).
