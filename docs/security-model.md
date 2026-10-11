# Security and Trust Model

> **Status:** 📐 Designed · **Scope:** the whole Rayshomar-Core system · **Last updated:** 2026-10-11
>
> Terms and abbreviations: see [overview §12](overview.md#12-notation-and-glossary). The words MUST, MUST NOT, SHOULD and MAY are used as defined in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

This document states what Rayshomar-Core protects, whom it trusts and for what, which threats it addresses, and what it explicitly does **not** guarantee. It is written for auditors, contributors and operators. A design change that weakens any property below needs an ADR.

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Plaintext ballot choices | Ballot privacy. They exist only on the voter's device, before encryption. |
| DSK shares | Any *t* shares can decrypt any ciphertext under the EK, including individual ballots. |
| SSKs and voter wallet keys | Whoever holds them can vote as that participant. |
| EK, EvK, CRS | If substituted, ballots could be encrypted to an attacker's key or proofs forged. |
| Eligibility list (credentials) and the credential ↔ external ID mapping | Integrity of who may vote; linkability between pseudonymous on-chain activity and real voters. |
| Election configuration and timing | Changing the candidates, rules or window changes the outcome. |
| WASM module artifacts | They handle every client-side secret. |
| DSC/PSC funds | They pay for the election. |
| Core-API operator keys | They authorize Core's on-chain actions (verification flags, tally, transitions). |

## 2. Actors and trust

"Trusted for X" means the system relies on that actor behaving honestly for X, and detecting misbehavior is not guaranteed. "Not trusted for X" means misbehavior concerning X is prevented or publicly detectable.

| Actor | Trusted for | Not trusted for |
|---|---|---|
| **Voter** | Keeping their own SSK and device safe | Anything else: may try to double-vote, submit invalid ballots, copy others' ballots or flood the system |
| **Each authority** | Keeping its DSK share secret, and taking part (liveness) | Privacy *individually*: any set of fewer than *t* key holders learns nothing |
| **Core-API / Core operator** | Liveness; timing and state transitions ([ADR-0014](adr/0014-interface-driven-governance.md)); relaying aided ballots without censoring them; publishing a correct eligibility list | Ballot privacy (it holds one share; [ADR-0006](adr/0006-core-api-holds-one-key-share.md)); tally correctness (recomputable); verification flags (re-checkable); which WASM code runs (pinned hashes) |
| **The Interface** | Deciding who is eligible (identity verification); requesting transitions | Ballot privacy; tally correctness |
| **Blockchain** | Ordering, immutability, availability, timestamps | Confidentiality: everything on chain is public |
| **Bundler / NaaS provider** | — | Anything: it may censor or delay, which is mitigated by alternatives (§4) |
| **Auditor** | — | — (auditors verify; nothing depends on them) |

**Collusion bound.** The privacy guarantees hold as long as **fewer than *t* key holders collude**. Core-API counts as one key holder, so Core plus *t − 1* authorities *can* decrypt anything, individual ballots included. Choosing *t* and the authorities is therefore the most important security decision an organizer makes.

## 3. Security properties

| # | Property | Statement | How it is achieved | Status |
|---|---|---|---|---|
| S1 | **Ballot privacy** | No coalition of fewer than *t* key holders, together with any number of other actors, learns anything about an individual ballot beyond what the final result reveals. | Ballots are encrypted on the device under the EK; the DSK exists only as shares; only the aggregated cipher tally is ever decrypted. | 📐 (depends on the DKG protocol ❓) |
| S2 | **Eligibility** | Only credentials committed in the eligibility root can have a ballot accepted. | SAC or BBSC checks a Merkle proof against the root on the BBSC ([eligibility](protocols/eligibility.md)). | 📐 |
| S3 | **One counted ballot per credential** | At most one ballot per credential is counted. | The BBSC enforces the re-voting policy: either a single ballot, or the latest supersedes earlier ones ([ADR-0012](adr/0012-configurable-revoting-policy.md)). | 📐 |
| S4 | **Ballot well-formedness** | Only ciphertexts with a valid ZK proof, bound to this election and credential, are counted. | TFHE ZK-PoK verification with metadata binding; the verification flag goes on the BBSC. | 📐 |
| S5 | **Rule compliance without disclosure** | An invalid ballot (e.g. over-voting) contributes nothing, and nobody learns that it was invalid. | Homomorphic sanitization ([ADR-0004](adr/0004-homomorphic-ballot-sanitization.md)). | 📐 |
| S6 | **Recorded-as-cast** | A voter can check that their exact ballot was recorded. | The voter keeps the payload hash and compares it with the BBSC record. | 📐 |
| S7 | **Counted-as-recorded** | The published result is the correct decryption of the sanitized sum of the counted ballots. | Deterministic, recomputable sanitization and tally from public data plus the EvK; proofs of correct partial decryption. | 📐 (proofs ❓) |
| S8 | **Universal verifiability** | Anyone can verify S2–S7 from public data alone. | Everything needed is on the BBSC or referenced from it by hash; `rayshomar-cli verify`. | 📐 |
| S9 | **Code integrity** | Participants can detect that the WASM code they ran differs from the code announced for the election. | Module hashes pinned on the BBSC ([P4](overview.md#10-design-principles)). | 📐 |
| S10 | **No PII in Core** | Compromising Core does not disclose real identities. | Core stores only opaque external IDs ([P1](overview.md#10-design-principles)). | 📐 |
| S11 | **Cast-as-intended** | A voter can check that the ciphertext actually encodes their choice. | Not in v1. A Benaloh challenge is planned later; the encryption module keeps a hook for it ([ADR-0025](adr/0025-v1-ballot-feature-scope.md)). Until then: pinned WASM hashes (S9). | Deferred |

Requirements that follow:
- The threshold *t* MUST be at least 2, and Core-API MUST NOT hold more than one DSK share.
- Every ballot's ZK proof MUST be bound to the chain ID, the BBSC address and the submitting credential.
- Core-API MUST deserialize untrusted cryptographic data only with size-limited, versioned safe deserialization ([data formats](protocols/data-formats.md)).
- The plaintext of an individual ballot MUST NOT be decrypted at any point of the protocol. Only the cipher tally is decrypted.
- Core-API MUST store its DSK share encrypted at rest and MUST destroy it when the attempt reaches `Finished`, `Cancelled` or `Failed`.
- A decryption client MUST refuse to produce a partial decryption unless the BBSC holds at least *k* tally attestations for exactly the tally it is given. Core-API MUST NOT be a tally verifier ([ADR-0018](adr/0018-tally-attestations-before-decryption.md)).

## 4. Threats and mitigations

| # | Threat | Mitigation | Residual risk | Status |
|---|---|---|---|---|
| T1 | **Tampered WASM** served by a compromised Core or Interface, leaking choices or SSKs | Module hashes pinned on the BBSC; subresource integrity in web apps; **Proposed:** reproducible builds so anyone can rebuild and compare hashes | Voters who never check hashes rely on their client | 📐 |
| T2 | **Ballot copying / replay**: re-submitting someone else's ciphertext to mirror their vote | ZK proof metadata binds chain ID, BBSC address and credential; the BBSC checks that the credential matches the submitter | — | 📐 |
| T3 | **Invalid ballot** (over-vote, out-of-range value) | Range enforced by the ZK proof; ballot rules enforced by sanitization | — | 📐 |
| T4 | **Malformed or oversized data** used for DoS or deserialization bugs | ZK proof verification; safe deserialization with size limits; per-credential rate limits on the Core API | Chain-level spam costs the attacker gas | 📐 |
| T5 | **Double voting** | One credential per participant; re-voting policy enforced on chain | — | 📐 |
| T6 | **Ballot stuffing** by injecting fake credentials into the eligibility list | The list of leaves is published so every participant can check their own inclusion and the Interface/organizer can check the count. Publication only; no sign-off gate ([ADR-0020](adr/0020-eligibility-root-publish-only.md)) | Core and the Interface together remain trusted for the list (§2); stuffing is detectable only after the fact | 📐 |
| T7 | **Collusion of *t* or more key holders** | Organizer chooses independent authorities and a suitable *t*; Core counts as one | Inherent to threshold schemes | — |
| T8 | **Key loss or unavailable authorities** (fewer than *t* available at Finishing) | Choose *n* comfortably above *t*; passphrase-encrypted share backups ([ADR-0019](adr/0019-passphrase-encrypted-share-backups.md)); deadline then `Failed` state; key resharing once a production backend supports it | Lost shares without backups can make an election undecryptable | 📐 |
| T9 | **Censorship** of aided ballots by Core-API or a bundler | Voters can use alternative bundlers or the self-pay path; voters upload off-chain ballots to IPFS themselves ([ADR-0027](adr/0027-ipfs-client-uploads.md)); voters check inclusion by hash | Self-pay requires a funded wallet | 📐 |
| T10 | **Coercion / vote buying** | Re-voting, when enabled, lets a voter override a coerced ballot later | No receipt-freeness (§5) | 📐 |
| T11 | **Timing manipulation** (stopping early, delaying start) | The BBSC enforces the window on chain; every transition is visible and attributable on chain | Core/Interface are trusted for transitions ([ADR-0014](adr/0014-interface-driven-governance.md)) | 📐 |
| T12 | **Draining sponsored funds** through the SAC/PSC | SAC may only call `BBSC.submitBallot`; PSC sponsors only known SACs targeting the active BBSC, within a per-election budget and per-credential limits | — | 📐 |
| T13 | **Linking credentials to real identities** | Only Core (opaque IDs) and the Interface hold the mapping; no PII in Core; Core erases its mapping after a per-election retention period ([ADR-0021](adr/0021-credential-lifecycle.md)) | Long retention periods keep the mapping exposed to a DB breach | 📐 |
| T14 | **Key substitution** (fake EK/EvK/CRS) | Hashes of all DKG outputs, derived from the on-chain DKG transcript, are published on the BBSC; clients check them before use | — | 📐 |
| T15 | **Wrong partial decryption** (to falsify the result) | Each partial carries a proof of correct decryption, verified by Core and re-verifiable by anyone | Depends on the protocol ❓ | ❓ |
| T16 | **Compromise of the Core DB or host** | DB holds no PII; ballots are encrypted; Core's DSK share is envelope-encrypted with a key outside the DB | The attacker gains one share plus operator capabilities (liveness, timing) | 📐 |
| T17 | **Compromise of a voter's device** | Out of scope; WebAuthn-backed SSKs reduce key theft | Inherent | — |
| T18 | **Decryption oracle**: the coordinator (Core) posts an individual ballot, or a "tally" of only a few ballots, as the cipher tally so key holders decrypt it | Mandatory **tally attestations**: *k* designated verifiers (never Core) recompute the tally natively and attest on chain; the BBSC opens the decryption window only then, and decryption clients check it ([ADR-0018](adr/0018-tally-attestations-before-decryption.md), [threshold decryption §3](protocols/threshold-decryption.md#3-tally-attestations)) | Collusion of all *k* attesting verifiers with Core (T19) | 📐 |
| T19 | **Verifier collusion**: the *k* attesting verifiers collude with Core and attest a fake tally | Organizers choose independent verifiers and *k ≥ 2* for high-stakes elections; verifiers are named on chain and accountable; anyone can recompute the tally afterwards and detect the false attestation | Detection comes only after the fact, when the ballot may already be decrypted | 📐 |
| T20 | **Theft of a DSK share backup** | Memory-hard passphrase encryption; backups deleted when the attempt ends ([ADR-0019](adr/0019-passphrase-encrypted-share-backups.md)) | Weak passphrases; authorities who keep backups | 📐 |

## 5. Limitations and non-goals

- **No receipt-freeness.** A voter who keeps their encryption randomness can prove how they voted. Re-voting reduces the risk but does not remove it.
- **No protection against a compromised voter device.**
- **Eligibility is only as good as the Interface's identity checks.** Core cannot detect a person registered under several external IDs.
- **Liveness depends on Core-API and the Interface** ([ADR-0014](adr/0014-interface-driven-governance.md), [ADR-0022](adr/0022-transition-permissions.md)), on *k* tally verifiers, and on at least *t* available key holders.
- **Pseudonymity, not anonymity, on chain.** Each ballot is linked to a credential on chain. Its *content* stays private, but participation, timing and the number of re-votes per credential are public.
- **No-chain mode gives up public verifiability.** The DB board is tamper-evident (hash-chained) but operated by Core.

## 6. Hardening ideas and their status

| Idea | Addresses | Status |
|---|---|---|
| Benaloh challenge: the voter may ask to "audit" an encryption, which reveals its randomness for checking and is then discarded, before encrypting the real ballot | S11 cast-as-intended | After v1 ([ADR-0025](adr/0025-v1-ballot-feature-scope.md)) |
| Reproducible WASM builds with published build instructions | T1 | Proposed |
| Authority sign-off (multisig) on the eligibility root | T6 | Not adopted for now ([ADR-0020](adr/0020-eligibility-root-publish-only.md)) |
| Key resharing / proactive refresh in the threshold protocol | T8 | With the production backend ([ADR-0016](adr/0016-develop-on-insecure-dev-backend.md)) |
| Deleting the credential ↔ external ID mapping after `Finished` | T13 | Adopted, configurable ([ADR-0021](adr/0021-credential-lifecycle.md)) |
| Mandatory cipher-tally verification before partial decryption | T18 | Adopted via attestations ([ADR-0018](adr/0018-tally-attestations-before-decryption.md)) |
