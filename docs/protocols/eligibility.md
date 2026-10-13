# Eligibility and Credentials

> **Status:** 📐 Designed · **Scope:** who may submit to a BBSC, and how that is proven on chain · **Last updated:** 2026-10-12
>
> Decisions: [ADR-0010](../adr/0010-signature-schemes-p256-and-secp256k1.md) (signature schemes), [ADR-0003 P1](../adr/0003-core-design-principles.md) (no PII), [ADR-0030](../adr/0030-cli-registration-tokens.md) (tokens), [ADR-0032](../adr/0032-native-key-holder-agent.md) (authorities register with tokens), [ADR-0036](../adr/0036-registration-integrity.md) (replacement, statistics, token-only), [ADR-0039](../adr/0039-authority-exclusion-needs-confirmation.md) (authority exclusion), [ADR-0041](../adr/0041-registration-stays-before-starting.md) (register early), [ADR-0050](../adr/0050-registration-bound-to-attempt.md) (attempt-bound registration), [ADR-0055](../adr/0055-client-obligations-and-mapping-retention.md) (mapping retention). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

The Interface decides **who** is eligible, by opaque external ID. This document defines how each eligible participant gets a **credential**, how the credentials are committed into a Merkle tree at Starting, and how the contracts check membership.

---

## 1. Credentials

| Kind | Code | Value stored | Used by | Proves control by |
|---|---|---|---|---|
| **P-256 SPK** (preferred) | `1` | Uncompressed public key `(x, y)`, 64 bytes | Aided voters, authorities | ECDSA-P256 signature, raw or as a WebAuthn assertion |
| **secp256k1 SPK** | `2` | Ethereum address of the key, 20 bytes | Aided voters, authorities | `ecrecover` signature |
| **EOA** | `3` | Wallet address, 20 bytes | Self-pay voters | Being `msg.sender` of the transaction |

- A participant has **exactly one** credential per attempt and chooses its kind, and so their payment mode, at registration.
- A WebAuthn passkey is bound to the domain that created it. A voter who registers one can sign only through that client for the rest of the attempt; a raw P-256 key in the CLI, a secp256k1 key or a wallet keeps other clients open ([ADR-0063](../adr/0063-client-portability-and-conformance.md)). **Proposed:** an election may restrict the origins whose WebAuthn signatures the SAC accepts.
- A credential value MUST NOT be registered for two participants of the same election.
- The same external ID MAY be both a voter and an authority of one election, for example a committee member who also votes. Each role is then a separate participant with its own credential. On chain, authority calls name their leaf and ballots from party-list leaves are refused, so the roles stay apart ([ADR-0049](../adr/0049-party-bound-calls-write-once-statuses.md)).
- Authorities MUST use an SPK (kind 1 or 2), generated in their key-holder agent and registered with a one-time token ([ADR-0032](../adr/0032-native-key-holder-agent.md)).

## 2. Registration (state `Ready`)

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

Voter registration normally goes through the Interface. A participant may also register directly with Core-API using a **one-time registration token** that the Interface issues, bound to (election, external ID). Core-API stores only the token's hash and accepts it once ([ADR-0030](../adr/0030-cli-registration-tokens.md)).

- **Authorities** always register directly, from their key-holder agent, with a token. Core-API MUST NOT accept an authority credential submitted with the Interface's bearer token ([ADR-0032](../adr/0032-native-key-holder-agent.md)).
- **Registration mode** ([ADR-0036](../adr/0036-registration-integrity.md)) is set per election:
  - `interface_or_token` (default): both paths above;
  - `token_only`: Core-API accepts only one-time tokens, which the organizer distributes through its own channel. **Proposed:** Core-API then returns the tokens encrypted to an organizer-supplied public key, so the Interface relays them without being able to read them.

The **registration message** binds the credential to one participant of one attempt of one election ([ADR-0050](../adr/0050-registration-bound-to-attempt.md)):

```
reg_msg = keccak256( "rayshomar/register/v1"
                   ‖ core_instance_id ‖ election_id ‖ attempt_no ‖ external_id
                   ‖ kind ‖ credential )
```

- Core-API MUST accept a new registration or a replacement only with a PoP made for the current `attempt_no`.
- A registration carried over to a new attempt keeps its original PoP. Core-API stores the attempt number the PoP was made for and verifies the PoP against it.
- After a reset, old PoPs therefore cannot be replayed.

| Kind | Proof of possession (PoP) |
|---|---|
| P-256 SPK | ECDSA-P256 signature over `reg_msg`, raw or a WebAuthn assertion with `reg_msg` as the challenge |
| secp256k1 SPK | Signature over `reg_msg` that `ecrecover`s to the credential address |
| EOA | EIP-191 `personal_sign` of `reg_msg` by the wallet |

- Core-API MUST verify the PoP before storing a credential.
- A participant MAY replace their credential while the attempt is in `Ready`. Once a credential is registered, Core-API MUST accept a replacement only with either a signature by the currently registered credential over the new `reg_msg`, or a fresh one-time token. The Interface's bearer token alone can register a first credential but cannot replace one ([ADR-0036](../adr/0036-registration-integrity.md)). **Proposed:** the signature is over `keccak256("rayshomar/replace/v1" ‖ reg_msg_new)`, made the same way as the PoP for the old credential's kind; `reg_msg_new` includes the attempt number, so the authorization cannot be replayed in another attempt. The last valid registration wins.
- Voters without a credential when Starting begins are **excluded** from the attempt.
- Authorities without a credential are excluded only after the Interface confirms it, having been shown the resulting *n*, *t* and collusion bound. Core-API refuses a start with missing authorities until then, and refuses any configuration with *t* > *n* ([ADR-0039](../adr/0039-authority-exclusion-needs-confirmation.md)).
- Registration stays before Starting. Clients SHOULD register participants at invitation time, remind them before the freeze, and show them their registration status ([ADR-0041](../adr/0041-registration-stays-before-starting.md)).
- When a new attempt is opened after `Cancelled` / `Failed`, **the Interface decides** whether registrations carry over or are reset ([ADR-0021](../adr/0021-credential-lifecycle.md)).
- **No recovery after Starting.** A credential cannot be replaced once the participant set is frozen. Voters should prefer synced passkeys so a lost device does not mean a lost key ([ADR-0021](../adr/0021-credential-lifecycle.md)).

## 3. The eligibility tree (state `Starting`)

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

**Tree.** Leaves are sorted, and pairs are hashed in sorted order with keccak256 (`StandardMerkleTree` / `MerkleProof.verify` compatible). The Rust implementation in Core-API and the CLI MUST produce byte-identical roots to the OpenZeppelin implementation.

**Outputs.**
- `eligibility_root` is written to the BBSC at deployment.
- The **full leaf list** is published: stored according to the attempt's storage strategy and referenced by hash from the BBSC. Anyone can then recompute the root, check their own inclusion, and count voters and authorities. This mitigates ballot stuffing ([security model T6](../security-model.md#4-threats-and-mitigations)).
- **Registration statistics** are published with the leaf list ([ADR-0036](../adr/0036-registration-integrity.md)):
  - participants listed and credentials registered, for voters and authorities;
  - registrations per channel (Interface or token);
  - replacements;
  - registrations in the last 24 hours before the freeze;
  - authorities excluded.

  They make bulk late registrations visible. Registrations made on behalf of voters who never register themselves remain undetectable (security model T6).
- Each participant's **Merkle proof** is stored in the Core DB and delivered through the Interface. It can also be recomputed from the published leaf list.
- Publication is the only safeguard. There is no sign-off gate before unlocking ([ADR-0020](../adr/0020-eligibility-root-publish-only.md)).

## 4. On-chain checks

| Path | Checked by | Check |
|---|---|---|
| Aided voter ballot | SAC `validateUserOp` | Merkle proof of `leaf(voter, kind 1/2, SPK, w)` + signature by that SPK over `userOpHash` + call data carries the same leaf ([ballot submission](ballot-submission.md)) |
| Authority message (DKG, partial decryption) | SAC `validateUserOp`, then BBSC | Same as above with `role = authority`; the call must target an authority function on the BBSC ([ADR-0026](../adr/0026-erc4337-infrastructure.md)). The BBSC checks that the call's leaf is in its party list, and refuses ballots from party-list leaves ([ADR-0049](../adr/0049-party-bound-calls-write-once-statuses.md)) |
| Self-pay ballot | BBSC | Merkle proof of `leaf(voter, kind 3, msg.sender, w)` |
| Core-API actions | BBSC | `msg.sender` holds the BBSC's operator role ([ADR-0014](../adr/0014-interface-driven-governance.md)) |

- **Proposed:** after a leaf's first successful proof, the SAC or BBSC MAY cache `eligible[leaf] = true` so re-votes skip the proof.
- In **no-chain mode** (development and tests only, [ADR-0035](../adr/0035-no-chain-mode-for-tests-only.md)) Core-API performs the same checks itself before appending to the DB board.

## 5. Privacy notes
- Leaves contain public keys and addresses only. The mapping `external_id ↔ credential` exists only in the Core DB and at the Interface ([P1](../overview.md#10-design-principles)).
- On chain a voter is **pseudonymous**: their credential is visible whenever they submit, but their ballot content is not.
- Core erases the `external_id ↔ credential` mapping after a **retention period configured per election** (0 = at `Finished`) ([ADR-0021](../adr/0021-credential-lifecycle.md)). Core's DB backups keep it until they expire, so the effective retention is the period plus the backup retention. Clients, the Interface included, MUST NOT keep credentials after registration and MUST erase their own link between person and credential within the same period ([ADR-0055](../adr/0055-client-obligations-and-mapping-retention.md), [client obligations §3](client-obligations.md#3-registration-and-the-identity-mapping)).
- In weighted elections, each leaf carries the voter's weight, so the published leaf list reveals it. The Interface MAY round weights into buckets ([ADR-0056](../adr/0056-accepted-v1-privacy-limits.md)).
- A credential reused in several elections, for example one passkey, links the voter's participation across them. Clients may register a new credential per election; nothing requires it ([ADR-0047](../adr/0047-accepted-v1-limitations.md)).

## 6. Open questions
- ❓ Format of the registration statistics ([ADR-0036](../adr/0036-registration-integrity.md)).
- ❓ How `token_only` tokens reach the organizer without the Interface reading them (**Proposed** above).

Earlier open questions were settled in [ADR-0020](../adr/0020-eligibility-root-publish-only.md), [ADR-0021](../adr/0021-credential-lifecycle.md), [ADR-0026](../adr/0026-erc4337-infrastructure.md) and [ADR-0030](../adr/0030-cli-registration-tokens.md). The eligibility cache (§4) is still **Proposed**.
