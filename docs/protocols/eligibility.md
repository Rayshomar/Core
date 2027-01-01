# Eligibility and Credentials

> **Status:** 🚧 Partly implemented · **Scope:** who may submit to a BBSC, and how that is proven on chain · **Last updated:** 2026-12-31
>
> Decisions: [BA-02 P1](../adr/Base_Architecture.md#ba-02-design-principles) (no PII), [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent) (authorities register with tokens), [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes) (signature schemes), [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) (tokens, replacement, statistics, token-only, attempt-bound registration), [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) (authority exclusion, register early, mapping retention), [ADR-0065](../adr/0065-canonical-encodings.md) (replacement and statistics formats), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) (WebAuthn assertions, token encryption), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md) (scheduled start), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md) (v1 deferrals), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md) (typed `reg_msg` and replacement encodings). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `EL-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

The Interface decides **who** is eligible, by opaque external ID. This document defines how each eligible participant gets a **credential**, how the credentials are committed into a Merkle tree at Starting, and how the contracts check membership.

---

## 1. Credentials

> **Status:** 🚧 Partly implemented: the credential kinds and their values ([`protocol::credential::Credential`](../../protocol/src/credential.rs)) and the WebAuthn rule [EL-15] ([`protocol::signature`](../../protocol/src/signature.rs)), tested against the vectors of `test-vectors/signatures.json` (rustdoc: `cargo doc -p protocol`); in Core-API, credential uniqueness per election [EL-01] and authorities registering only a kind 1 or 2 key with a token [EL-02] ([`registration`](../../src/registration.rs), `tests/registration_conformance.rs`). The [SAC](../../contracts/src/SharedAccount.sol) supports both raw signature schemes. WebAuthn remains in #30.

| Kind | Code | Value stored | Used by | Proves control by |
|---|---|---|---|---|
| **P-256 SPK** (preferred) | `1` | Uncompressed public key `(x, y)`, 64 bytes | Aided voters, authorities | ECDSA-P256 signature, raw or as a WebAuthn assertion |
| **secp256k1 SPK** | `2` | Ethereum address of the key, 20 bytes | Aided voters, authorities | `ecrecover` signature |
| **EOA** | `3` | Wallet address, 20 bytes | Self-pay voters | Being `msg.sender` of the transaction |

- A participant has **exactly one** credential per attempt and chooses its kind, and so their payment mode, at registration.
- A WebAuthn passkey is bound to the domain that created it. A voter who registers one can sign only through that client for the rest of the attempt; a raw P-256 key in the CLI, a secp256k1 key or a wallet keeps other clients open ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). Letting an election restrict the origins whose WebAuthn signatures the SAC accepts is deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)).
- **[EL-01]** A credential value MUST NOT be registered for two participants of the same election.
- The same external ID MAY be both a voter and an authority of one election, for example a committee member who also votes. Each role is then a separate participant with its own credential. On chain, authority calls name their leaf and ballots from party-list leaves are refused, so the roles stay apart ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
- **[EL-02]** Authorities MUST use an SPK (kind 1 or 2), generated in their key-holder agent and registered with a one-time token ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
- **[EL-15]** A WebAuthn assertion, whether a PoP, a replacement signature or a UserOp signature, MUST be accepted only if its authenticator data has the UP and UV flags set, its client data has `type` `webauthn.get`, and its challenge equals the hash being signed (`reg_msg`, the replacement hash of [EL-13], or `userOpHash`). Core-API, `rayshomar-cli` and the SAC apply the same rule ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)).

## 2. Registration (state `Ready`)

> **Status:** 🚧 Partly implemented: `reg_msg` and PoP verification ([EL-04], [EL-05]) are in [`protocol`](../../protocol/src/signature.rs), tested against `test-vectors/signatures.json`. Core-API issues one-time tokens (stored as SHA-256 hashes, single use, with expiry) and registers credentials in `ready` through the Main API (voters only, [EL-03]) and with a token (voters and authorities), verifying the PoP for the current attempt before storing it, and reports the registration progress ([`registration`](../../src/registration.rs), `tests/registration_conformance.rs`). The [CLI](../../cli/README.md) registers both local SPK kinds directly with tokens and permits Interface uploads only for voter keys ([EL-02], [EL-03]). Remaining: replacement ([EL-06], [EL-13]), `token_only` ([EL-16]) and the statistics (#59).

> [!NOTE]
> **Proposed** (built by #140, not yet confirmed by the owner): the endpoints, status codes and check order of [`registration`](../../src/registration.rs) and Swagger; a token of 32 bytes from the OS RNG written `0x` and 64 lowercase hex digits, valid 7 days by default and 30 at most; one identical 401 for every bad token; a second registration of a participant refused (D-07 of #36).

```mermaid
sequenceDiagram
    actor P as Participant (signing module)
    participant I as Interface
    participant C as Core-API
    I->>C: (earlier) create election with external IDs
    P->>P: generate key pair (or use WebAuthn / wallet)
    P->>P: sign registration message → PoP
    P->>I: credential + PoP
    I->>C: register(external_id, kind, credential, PoP)
    C->>C: verify PoP, check uniqueness, store
    C-->>I: registered
    opt direct registration, e.g. rayshomar-cli
        I-->>P: one-time registration token
        P->>C: register(token, kind, credential, PoP)
        C->>C: accept token once, verify PoP, store
    end
```

Voter registration normally goes through the Interface. A participant may also register directly with Core-API using a **one-time registration token** that the Interface issues, bound to (election, external ID). Core-API stores only the token's hash and accepts it once ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)).

- **Authorities** always register directly, from their key-holder agent, with a token. **[EL-03]** Core-API MUST NOT accept an authority credential submitted with the Interface's bearer token ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
- **Registration mode** ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)) is set per election:
  - `interface_or_token` (default): both paths above;
  - `token_only`: Core-API accepts only one-time tokens, which the organizer distributes through its own channel. Core-API then returns the tokens encrypted to an X25519 public key the organizer supplies, so the Interface relays them without being able to read them. **[EL-16]** In `token_only` elections, Core-API MUST return registration tokens only HPKE-encrypted ([DF-08]) to the organizer's key ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)).

The **registration message** binds the credential to one participant of one attempt of one election ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)):

```
reg_msg = keccak256( abi.encode( "rayshomar/register/v1",
              bytes32 core_instance_id, bytes16 election_id, uint32 attempt_no,
              string external_id, uint8 kind, bytes credential ) )
```

`kind` is the code of §1 and `credential` the value stored for it. The fields are ABI-encoded, not packed, so two different tuples never give the same bytes ([DF-17] in [data formats §3](data-formats.md#3-hashing-and-domain-separation), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)).

- **[EL-04]** Core-API MUST accept a new registration or a replacement only with a PoP made for the current `attempt_no`.
- A registration carried over to a new attempt keeps its original PoP. Core-API stores the attempt number the PoP was made for and verifies the PoP against it.
- After a reset, old PoPs therefore cannot be replayed.

| Kind | Proof of possession (PoP) |
|---|---|
| P-256 SPK | ECDSA-P256 signature over `reg_msg`, raw or a WebAuthn assertion with `reg_msg` as the challenge |
| secp256k1 SPK | Signature over `reg_msg` that `ecrecover`s to the credential address |
| EOA | EIP-191 `personal_sign` of `reg_msg` by the wallet |

The signature encodings and the exact accept rules are in [data formats §3.1](data-formats.md#31-signature-encodings) ([DF-21]).

- **[EL-05]** Core-API MUST verify the PoP before storing a credential.
- A participant MAY replace their credential while the attempt is in `Ready`. **[EL-06]** Once a credential is registered, Core-API MUST accept a replacement only with either a signature by the currently registered credential over the new `reg_msg`, or a fresh one-time token. The Interface's bearer token alone can register a first credential but cannot replace one ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)). **[EL-13]** The signature MUST be over `keccak256(abi.encode("rayshomar/replace/v1", bytes32 reg_msg_new))`, made the same way as the PoP for the old credential's kind ([ADR-0065](../adr/0065-canonical-encodings.md), encoding [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)). `reg_msg_new` includes the attempt number, so the authorization cannot be replayed in another attempt. The last valid registration wins.
- Voters without a credential when Starting begins are **excluded** from the attempt.
- Authorities without a credential are excluded only after the Interface confirms it, having been shown the resulting *n*, *t* and collusion bound. Core-API refuses a start with missing authorities until then, and refuses any configuration with *t* > *n* ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)). **[EL-17]** When a scheduled start time is reached with an authority missing and no confirmation, Core-API MUST keep the attempt in `Ready` and report the missing authorities ([ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md)). 🚧 Core-API's scheduler runs the guarded start at the start time; with an authority missing it writes nothing, logs their number and reports it as `missing_authorities` on the election read until they register ([`workers::scheduler`](../../src/workers/scheduler.rs), `tests/scheduler.rs`); the Interface's confirmation of an exclusion is #60.
- Registration stays before Starting. **[EL-07]** Clients SHOULD register participants at invitation time ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- **[EL-08]** Clients SHOULD remind them before the freeze ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- **[EL-09]** Clients SHOULD show them their registration status ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- When a new attempt is opened after `Cancelled` / `Failed`, **the Interface decides** whether registrations carry over or are reset ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- **No recovery after Starting.** A credential cannot be replaced once the participant set is frozen. Voters should prefer synced passkeys so a lost device does not mean a lost key ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).

## 3. The eligibility tree (state `Starting`)

> **Status:** 🚧 Partly implemented: the leaf ([DF-17]), the tree, proofs and `verify_proof` ([EL-10]) are in [`protocol::merkle`](../../protocol/src/merkle.rs), byte-identical to OpenZeppelin's `StandardMerkleTree` on the vectors of `test-vectors/merkle.json`. Core-API freezes the participants with a credential in the start's transaction, writes each leaf, `leaf_index` and proof, the root and the leaf list (the **Proposed** encoding of [data formats §4](data-formats.md#4-large-data-and-blob-references)), records them in the no-chain board's configuration and serves each participant's proof and, in no-chain mode, the leaf-list bytes ([`registry::freeze`](../../src/registry/freeze.rs), `tests/starting_conformance.rs`). The [BBSC](../../contracts/src/BulletinBoard.sol) checks self-pay proofs. The [SAC](../../contracts/src/SharedAccount.sol) stores the same frozen root per board and checks aided proofs. Registration statistics ([EL-14], #59) and EVM publication (#52) remain planned.

At Starting step 2 Core-API freezes the participant set and builds one Merkle tree per attempt.

**Leaf.** Following the OpenZeppelin `StandardMerkleTree` convention (double hashing prevents second-preimage attacks):

```
leaf = keccak256( keccak256( abi.encode(uint8 role, uint8 kind, bytes credential, uint64 weight) ) )
```

| Field | Values |
|---|---|
| `role` | `1` voter, `2` authority |
| `kind` | credential kind from §1 |
| `credential` | the stored credential value |
| `weight` | voter weight (`1` unless the ballot type uses weighting); `0` for authorities |

**Tree.** Leaves are sorted, and pairs are hashed in sorted order with keccak256 (`StandardMerkleTree` / `MerkleProof.verify` compatible). **[EL-10]** The Rust implementation in Core-API and the CLI MUST produce byte-identical roots to the OpenZeppelin implementation.

**Outputs.**
- `eligibility_root` is written to the BBSC at deployment.
- The **full leaf list** is published: stored according to the attempt's storage strategy and referenced by hash from the BBSC. Anyone can then recompute the root, check their own inclusion, and count voters and authorities. This mitigates ballot stuffing ([security model T6](../security-model.md#4-threats-and-mitigations)).
- **Registration statistics** are published with the leaf list ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)):
  - participants listed and credentials registered, for voters and authorities;
  - registrations per channel (Interface or token);
  - replacements;
  - registrations in the last 24 hours before the freeze;
  - authorities excluded.

  They make bulk late registrations visible. Registrations made on behalf of voters who never register themselves remain undetectable (security model T6).

  **[EL-14]** Core-API MUST publish the statistics as an ABI-encoded struct with these fields, referenced from the BBSC by a BlobRef ([ADR-0065](../adr/0065-canonical-encodings.md), [data formats §4](data-formats.md#4-large-data-and-blob-references)).
- Each participant's **Merkle proof** is stored in the Core DB and delivered through the Interface. It can also be recomputed from the published leaf list.
- Publication is the only safeguard. There is no sign-off gate before unlocking ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)).

## 4. On-chain checks

> **Status:** 🚧 Partly implemented. The BBSC verifies self-pay wallet leaves, refuses party-list leaves on ballot submission and checks the operator for lifecycle calls. The SAC verifies secp256k1 and raw P-256 signatures and binds each operation to the proved leaf and its role. WebAuthn remains in #30.

| Path | Checked by | Check |
|---|---|---|
| Aided voter ballot | SAC `validateUserOp` | Merkle proof of `leaf(voter, kind 1/2, SPK, w)` + signature by that SPK over `userOpHash` + call data carries the same leaf ([ballot submission](ballot-submission.md)) |
| Authority message (DKG, partial decryption) | SAC `validateUserOp`, then BBSC | Same as above with `role = authority`; the call must target an authority function on the BBSC ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)). The BBSC checks that the call's leaf is in its party list, and refuses ballots from party-list leaves ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)) |
| Self-pay ballot | BBSC | Merkle proof of `leaf(voter, kind 3, msg.sender, w)` |
| Core-API actions | BBSC | `msg.sender` holds the BBSC's operator role ([BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) |

- Deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)): after a leaf's first successful proof, the SAC or BBSC could cache `eligible[leaf] = true` so re-votes skip the proof.
- In **no-chain mode** (development and tests only, [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) Core-API performs the same checks itself before appending to the DB board.

## 5. Privacy notes
- Leaves contain public keys and addresses only. The mapping `external_id ↔ credential` exists only in the Core DB and at the Interface ([P1](../overview.md#10-design-principles)).
- On chain a voter is **pseudonymous**: their credential is visible whenever they submit, but their ballot content is not.
- Core erases the `external_id ↔ credential` mapping after a **retention period configured per election** (0 = at `Finished`) ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)). Core's DB backups keep it until they expire, so the effective retention is the period plus the backup retention. **[EL-11]** Clients, the Interface included, MUST NOT keep credentials after registration ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [client obligations §3](client-obligations.md#3-registration-and-the-identity-mapping)).
- **[EL-12]** Clients, the Interface included, MUST erase their own link between person and credential within the same period ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [client obligations §3](client-obligations.md#3-registration-and-the-identity-mapping)).
- In weighted elections, each leaf carries the voter's weight, so the published leaf list reveals it. The Interface MAY round weights into buckets ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- A credential reused in several elections, for example one passkey, links the voter's participation across them. Clients may register a new credential per election; nothing requires it ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).

## 6. Open questions

Earlier open questions were settled in [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility), [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) and [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship); the formats of the replacement authorization and the statistics in [ADR-0065](../adr/0065-canonical-encodings.md), and the delivery of `token_only` tokens in [ADR-0066](../adr/0066-cryptographic-building-blocks.md). The eligibility cache (§4) is deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)).
