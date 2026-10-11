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
| **Each authority** | Keeping its DSK share secret in its key-holder agent ([ADR-0032](adr/0032-native-key-holder-agent.md)), taking part (liveness), and checking the party list and verifier set it approves | Privacy *individually*: any set of fewer than *t* key holders learns nothing |
| **Core-API / Core operator** | Liveness; timing and state transitions ([ADR-0014](adr/0014-interface-driven-governance.md)); relaying aided ballots without censoring them; publishing a correct eligibility list | Ballot privacy (it holds one share; [ADR-0006](adr/0006-core-api-holds-one-key-share.md)); tally correctness (recomputable); verification flags (re-verified by verifiers before decryption, [ADR-0033](adr/0033-attestations-re-verify-every-ballot.md)); the result (attested by verifiers, [ADR-0037](adr/0037-core-partial-first-attested-results.md)); which WASM code runs (pinned hashes, checkable by auditors) |
| **The Interface** | Deciding who is eligible (identity verification); registering credentials on behalf of voters (T6); requesting transitions; proposing authorities, *t*, verifiers and *k*; **the privacy and cast-as-intended of each ballot cast through its voting page** (T21) | Authorities' DSK shares, which never pass through it ([ADR-0032](adr/0032-native-key-holder-agent.md)); the verifier set, which the authorities approve ([ADR-0034](adr/0034-authorities-approve-verifiers.md)); tally correctness |
| **Tally verifiers** | As a group of *k* ≥ 2 approved by the authorities: re-verifying every ballot that can affect the count, recomputing the tally and attesting tally and result honestly ([ADR-0033](adr/0033-attestations-re-verify-every-ballot.md), [ADR-0034](adr/0034-authorities-approve-verifiers.md)); liveness | *Individually*: fewer than *k* colluding verifiers cannot open the decryption window or post a result |
| **Blockchain** | Ordering, immutability, availability, timestamps | Confidentiality: everything on chain is public |
| **RPC provider of a key holder or verifier** | Correct chain data for the party that chose it (T26, [ADR-0035](adr/0035-no-chain-mode-for-tests-only.md)) | — |
| **Bundler / NaaS provider** | — | Anything else: it may censor or delay, which is mitigated by alternatives (§4) |
| **Auditor** | — | — (auditors verify; nothing depends on them) |

**Collusion bound.** The privacy guarantees hold as long as **fewer than *t* key holders collude**. Core-API counts as one key holder, so Core plus *t − 1* authorities *can* decrypt anything, individual ballots included. Choosing *t* and the authorities is therefore the most important security decision an organizer makes.

❓ The bound actually achieved depends on the production backend. Robust threshold protocols such as Zama's Threshold KMS tolerate fewer than *n*/3 corrupt parties in small groups, whatever *t* is configured ([review SEC-07](reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model)). This is settled together with the backend choice ([ADR-0016](adr/0016-develop-on-insecure-dev-backend.md)).

## 3. Security properties

| # | Property | Statement | How it is achieved | Status |
|---|---|---|---|---|
| S1 | **Ballot privacy** | No coalition of fewer than *t* key holders, together with any number of other actors, learns anything about an individual ballot beyond what the final result reveals. The one exception is the client a voter votes with, for that voter's own ballot (T21). | Ballots are encrypted on the device under the EK; the DSK exists only as shares, held in key-holder agents ([ADR-0032](adr/0032-native-key-holder-agent.md)); only an attested cipher tally of at least `min_counted` ballots is ever decrypted ([ADR-0033](adr/0033-attestations-re-verify-every-ballot.md)). | 📐 (depends on the DKG protocol ❓) |
| S2 | **Eligibility** | Only credentials committed in the eligibility root can have a ballot accepted. | SAC or BBSC checks a Merkle proof against the root on the BBSC ([eligibility](protocols/eligibility.md)). Which credentials enter the root is only as good as the registration channel (T6, [ADR-0036](adr/0036-registration-integrity.md)). | 📐 |
| S3 | **One counted ballot per credential** | At most one ballot per credential is counted. | The BBSC enforces the re-voting policy: either a single ballot, or the latest supersedes earlier ones ([ADR-0012](adr/0012-configurable-revoting-policy.md)). | 📐 |
| S4 | **Ballot well-formedness** | Only ciphertexts with a valid ZK proof, bound to this election and credential, are counted. | TFHE ZK-PoK verification with metadata binding; the verification flag goes on the BBSC. | 📐 |
| S5 | **Rule compliance without disclosure** | An invalid ballot (e.g. over-voting) contributes nothing, and nobody learns that it was invalid. | Homomorphic sanitization ([ADR-0004](adr/0004-homomorphic-ballot-sanitization.md)). | 📐 |
| S6 | **Recorded-as-cast** | A voter can check that their exact ballot was recorded. | The voter keeps the payload hash and compares it with the BBSC record. | 📐 |
| S7 | **Counted-as-recorded** | The published result is the correct decryption of the sanitized sum of the counted ballots. | Deterministic, recomputable sanitization and tally from public data plus the EvK; proofs of correct partial decryption; *k* verifier attestations of the counted set, the tally and the result before Finished ([ADR-0033](adr/0033-attestations-re-verify-every-ballot.md), [ADR-0037](adr/0037-core-partial-first-attested-results.md)). | 📐 (proofs ❓) |
| S8 | **Universal verifiability** | Anyone can verify S2–S7 from public data alone. | Everything needed is on the BBSC or referenced from it by hash; `rayshomar-cli verify`. | 📐 |
| S9 | **Code integrity** | Auditors can detect that the WASM code served for an election differs from the code announced for it. Voters in a browser cannot see which code ran and rely on the page that loads it (T21). | Module hashes pinned on the BBSC ([P4](overview.md#10-design-principles)), taken from a signed release manifest of reproducible builds ([ADR-0044](adr/0044-signed-release-manifest.md)). | 📐 |
| S10 | **No PII in Core** | Compromising Core does not disclose real identities. | Core stores only opaque external IDs ([P1](overview.md#10-design-principles)). | 📐 |
| S11 | **Cast-as-intended** | A voter can check that the ciphertext actually encodes their choice. | Not in v1. A Benaloh challenge is planned later; the encryption module keeps a hook for it ([ADR-0025](adr/0025-v1-ballot-feature-scope.md)). Until then: pinned WASM hashes (S9). | Deferred |

Requirements that follow:
- The threshold *t* MUST be at least 2, and Core-API MUST NOT hold more than one DSK share.
- Every ballot's ZK proof MUST be bound to the chain ID, the BBSC address and the submitting credential.
- Core-API MUST deserialize untrusted cryptographic data only with size-limited, versioned safe deserialization ([data formats](protocols/data-formats.md)).
- The plaintext of an individual ballot MUST NOT be decrypted at any point of the protocol. Only the cipher tally is decrypted.
- Core-API MUST store its DSK share encrypted at rest, MUST NOT include it in backups, and MUST destroy it when the attempt reaches `Finished`, `Cancelled` or `Failed` ([ADR-0045](adr/0045-key-material-excluded-from-backups.md)).
- Ballot bytes MUST be stored on chain, in calldata or contract storage, never only off chain ([ADR-0042](adr/0042-ballots-stay-on-chain.md)).
- Verifiers, key-holder agents and `rayshomar-cli verify` MUST recompute the minimum tally width from the published leaf list and refuse a smaller recorded width ([ADR-0043](adr/0043-everyone-checks-tally-width.md)).
- Core-API MUST pin only WASM digests from a signed release manifest. Key-holder agents MUST refuse an election whose digests or `backend_id` are not in a manifest they trust ([ADR-0044](adr/0044-signed-release-manifest.md)).
- Authorities' DSK shares MUST be generated, stored and used only in a key-holder agent the authority controls, never in a page served by the Interface. Authorities MUST register their credentials with a one-time registration token ([ADR-0032](adr/0032-native-key-holder-agent.md)).
- A decryption client MUST refuse to produce a partial decryption unless the BBSC, read through an RPC endpoint its operator trusts, holds at least *k* tally attestations for exactly the tally it is given, from the verifier set it approved, over a counted list of at least `min_counted` ballots. Core-API MUST NOT be a tally verifier ([ADR-0018](adr/0018-tally-attestations-before-decryption.md), [ADR-0033](adr/0033-attestations-re-verify-every-ballot.md), [ADR-0034](adr/0034-authorities-approve-verifiers.md), [ADR-0035](adr/0035-no-chain-mode-for-tests-only.md)).
- A tally verifier MUST re-verify every ballot that can affect the counted list and MUST attest only if its own counted list and tally equal the posted ones. *k* MUST be at least 2 outside development, and the verifier set MUST be approved by every authority in DKG round 0 ([ADR-0033](adr/0033-attestations-re-verify-every-ballot.md), [ADR-0034](adr/0034-authorities-approve-verifiers.md)).
- The BBSC MUST accept authority partial decryptions only after Core-API's own partial, MUST accept a result only with *k* verifier result attestations, and MUST allow `fail()` after the decryption deadline only if fewer than *t* partials were posted ([ADR-0037](adr/0037-core-partial-first-attested-results.md)).
- Core-API MUST NOT replace a registered credential without a signature by that credential or a fresh one-time token ([ADR-0036](adr/0036-registration-integrity.md)), and MUST NOT exclude a configured authority at Starting without the Interface's explicit confirmation ([ADR-0039](adr/0039-authority-exclusion-needs-confirmation.md)).

## 4. Threats and mitigations

| # | Threat | Mitigation | Residual risk | Status |
|---|---|---|---|---|
| T1 | **Tampered WASM** served by a compromised Core or Interface, leaking choices or SSKs | Module hashes pinned on the BBSC; subresource integrity in web apps; authorities don't run Interface-served code ([ADR-0032](adr/0032-native-key-holder-agent.md)); reproducible builds and a signed release manifest that clients and `verify` check ([ADR-0044](adr/0044-signed-release-manifest.md)) | Voters cannot check what ran in their browser and rely on the page (T21) | 📐 |
| T2 | **Ballot copying / replay**: re-submitting someone else's ciphertext to mirror their vote | ZK proof metadata binds chain ID, BBSC address and credential; the BBSC checks that the credential matches the submitter | — | 📐 |
| T3 | **Invalid ballot** (over-vote, out-of-range value) | Range enforced by the ZK proof; ballot rules enforced by sanitization | — | 📐 |
| T4 | **Malformed or oversized data** used for DoS or deserialization bugs | ZK proof verification; safe deserialization with size limits; per-credential rate limits on the Core API | Chain-level spam costs the attacker gas | 📐 |
| T5 | **Double voting** | One credential per participant; re-voting policy enforced on chain | — | 📐 |
| T6 | **Ballot stuffing** by injecting fake credentials into the eligibility list | The list of leaves is published so every participant can check their own inclusion and the Interface/organizer can check the count. Publication only; no sign-off gate ([ADR-0020](adr/0020-eligibility-root-publish-only.md)). Registration statistics and optional token-only registration ([ADR-0036](adr/0036-registration-integrity.md)) | The registration channel (normally the Interface) and Core remain trusted for the list (§2). Each of them alone can register credentials for eligible voters who never register; this is **undetectable**, because the count stays within the electorate. Bulk late registrations are visible in the statistics | 📐 |
| T7 | **Collusion of *t* or more key holders** | Organizer chooses independent authorities and a suitable *t*; Core counts as one | Inherent to threshold schemes | — |
| T8 | **Key loss or unavailable authorities** (fewer than *t* available at Finishing) | Choose *n* comfortably above *t*; passphrase-encrypted share backups ([ADR-0019](adr/0019-passphrase-encrypted-share-backups.md)); deadline then `Failed` state; key resharing once a production backend supports it | Lost shares without backups can make an election undecryptable | 📐 |
| T9 | **Censorship** of aided ballots by Core-API or a bundler | Voters can use alternative bundlers or the self-pay path; ballots are on chain, so no upload can be refused ([ADR-0042](adr/0042-ballots-stay-on-chain.md)); voters check inclusion by hash | Self-pay requires a funded wallet | 📐 |
| T10 | **Coercion / vote buying** | Re-voting, when enabled, lets a voter override a coerced ballot later | No receipt-freeness (§5). Overrides are publicly visible per credential, and a coercer holding the key can vote last; re-voting helps only against a coercer who neither learns nor keeps the credential. Stronger protection is a research item ([ADR-0046](adr/0046-revoting-coercion-limits.md)) | 📐 |
| T11 | **Timing manipulation** (stopping early, delaying start) | The BBSC enforces the window on chain; every transition is visible and attributable on chain | Core/Interface are trusted for transitions ([ADR-0014](adr/0014-interface-driven-governance.md)) | 📐 |
| T12 | **Draining sponsored funds** through the SAC/PSC | SAC may only call `BBSC.submitBallot`; PSC sponsors only known SACs targeting the active BBSC, within a per-election budget and per-credential limits | — | 📐 |
| T13 | **Linking credentials to real identities** | Only Core (opaque IDs) and the Interface hold the mapping; no PII in Core; Core erases its mapping after a per-election retention period ([ADR-0021](adr/0021-credential-lifecycle.md)) | Long retention periods keep the mapping exposed to a DB breach | 📐 |
| T14 | **Key substitution** (fake EK/EvK/CRS) | Hashes of all DKG outputs, derived from the on-chain DKG transcript, are published on the BBSC; clients check them before use | — | 📐 |
| T15 | **Wrong partial decryption** (to falsify the result) | Each partial carries a proof of correct decryption, verified by Core and re-verifiable by anyone | Depends on the protocol ❓ | ❓ |
| T16 | **Compromise of the Core DB or host** | DB holds no PII; ballots are encrypted; Core's DSK share is envelope-encrypted with a key outside the DB | The attacker gains one share plus operator capabilities (liveness, timing) | 📐 |
| T17 | **Compromise of a voter's device** | Out of scope; WebAuthn-backed SSKs reduce key theft | Inherent | — |
| T18 | **Decryption oracle**: the coordinator (Core) posts an individual ballot, or a "tally" of only a few ballots, as the cipher tally so key holders decrypt it | Mandatory **tally attestations**: *k* ≥ 2 verifiers approved by the authorities (never Core) re-verify every ballot, recompute the tally natively and attest on chain; the BBSC opens the decryption window only then and only for at least `min_counted` ballots, and decryption clients check it ([ADR-0018](adr/0018-tally-attestations-before-decryption.md), [ADR-0033](adr/0033-attestations-re-verify-every-ballot.md), [ADR-0034](adr/0034-authorities-approve-verifiers.md), [threshold decryption §3](protocols/threshold-decryption.md#3-tally-attestations)) | Collusion of all *k* attesting verifiers with Core (T19); a lying chain-data source (T26) | 📐 |
| T19 | **Verifier collusion**: the *k* attesting verifiers collude with Core and attest a fake tally | *k* ≥ 2; the authorities approve the verifier set in DKG round 0 ([ADR-0034](adr/0034-authorities-approve-verifiers.md)); verifiers are named on chain and accountable; anyone can recompute the tally afterwards and detect the false attestation | Detection comes only after the fact, when the ballot may already be decrypted | 📐 |
| T20 | **Theft of a DSK share backup** | Memory-hard passphrase encryption; backups deleted when the attempt ends ([ADR-0019](adr/0019-passphrase-encrypted-share-backups.md)) | Weak passphrases; authorities who keep backups | 📐 |
| T21 | **Malicious or compromised voting page**: the client a voter votes with reads their choices, encrypts different ones or fakes the inclusion check | Open-source `rayshomar-cli` as an alternative client; payload hash checkable on an independent explorer; Benaloh challenge after v1 ([ADR-0025](adr/0025-v1-ballot-feature-scope.md)) | A voter using the Interface's page trusts it for their own ballot's privacy and cast-as-intended ([ADR-0032](adr/0032-native-key-holder-agent.md)) | 📐 |
| T22 | **Wrong verification flags**: Core rejects valid ballots or accepts invalid ones to shrink or shift the counted set; a counted set of one ballot turns the tally into a decryption oracle | Verifiers re-verify every ballot that can affect the count before attesting; no decryption below `min_counted` ballots ([ADR-0033](adr/0033-attestations-re-verify-every-ballot.md)) | Wrong flags block decryption, so the attempt fails (liveness) | 📐 |
| T23 | **Silent credential replacement** before the freeze, to lock a voter out and vote in their place | A replacement needs a signature by the current credential or a fresh one-time token ([ADR-0036](adr/0036-registration-integrity.md)); voters check their own inclusion | — | 📐 |
| T24 | **Result veto**: Core combines the authorities' partials with its own share privately, sees the result, then withholds its partial or marks valid partials invalid to force a re-run | Core posts its partial first; results are posted by anyone with *k* verifier attestations; `fail()` only if fewer than *t* partials were posted ([ADR-0037](adr/0037-core-partial-first-attested-results.md)) | Core can still block decryption before seeing anything (liveness) | 📐 |
| T25 | **Verification backlog**: one voter floods cheap ballots that must all be verified, so the attempt never leaves Stopped | On-chain cap per credential, newest-first verification, deadline for Stopped ([ADR-0040](adr/0040-per-credential-ballot-cap.md)) | Up to *N* × cap verifications | 📐 |
| T26 | **Lying chain-data source**: the RPC endpoint of a key holder or verifier shows a fake open window, tally or attestations | Key holders and verifiers choose their own RPC; no-chain mode for tests only ([ADR-0035](adr/0035-no-chain-mode-for-tests-only.md)) | A compromised or colluding RPC provider | 📐 |
| T27 | **Silent shrinking of the key-holder set**: authorities who haven't registered are dropped at Starting, leaving e.g. Core plus one authority with the whole key | Exclusion only with the Interface's explicit confirmation, shown the new *n* and bound; *t* ≤ *n* checked ([ADR-0039](adr/0039-authority-exclusion-needs-confirmation.md)) | Careless confirmations | 📐 |
| T28 | **Threshold-model mismatch**: the production backend's corruption bound is lower than *t* − 1 | ❓ Settled with the backend choice ([review SEC-07](reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model), [ADR-0016](adr/0016-develop-on-insecure-dev-backend.md)) | ❓ | ❓ |
| T29 | **Tally overflow**: a too-small tally width *W* makes counts wrap around, and verifiers reproduce the wrapped value | Verifiers, key-holder agents and `verify` recompute the minimum *W* from public data and refuse a smaller one ([ADR-0043](adr/0043-everyone-checks-tally-width.md)) | — | 📐 |
| T30 | **Self-declared code or backend**: a self-built Core pins its own modules or labels `insecure-dev` as production | Signed release manifest; agents and `verify` refuse unknown digests and backend IDs; `verify` re-checks the DKG transcript ([ADR-0044](adr/0044-signed-release-manifest.md)) | Voters in a browser cannot check (T21) | 📐 |
| T31 | **Delayed share compromise**: someone later obtains *t* shares (old DB backups, retained authority backups) and decrypts the stored ballots | Core's share is excluded from backups and destroyed at the end ([ADR-0045](adr/0045-key-material-excluded-from-backups.md)); authority backups are deleted ([ADR-0019](adr/0019-passphrase-encrypted-share-backups.md)) | No everlasting privacy (§5) | 📐 |

## 5. Limitations and non-goals

- **No receipt-freeness.** A voter who keeps their encryption randomness can prove how they voted. Re-voting reduces the risk but does not remove it.
- **No protection against a compromised voter device.**
- **Eligibility is only as good as the Interface's identity checks** and its registrations. Core cannot detect a person registered under several external IDs, nor credentials registered for voters who never registered themselves (T6).
- **The voting client is trusted by the voter who uses it** for that ballot's privacy and cast-as-intended (T21).
- **Liveness depends on Core-API and the Interface** ([ADR-0014](adr/0014-interface-driven-governance.md), [ADR-0022](adr/0022-transition-permissions.md)), on *k* tally verifiers (for the tally and the result), on every authority during each DKG round, and on at least *t* available key holders at Finishing. A DKG dropout fails the attempt ([ADR-0047](adr/0047-accepted-v1-limitations.md)).
- **Pseudonymity, not anonymity, on chain.** Each ballot is linked to a credential on chain. Its *content* stays private, but participation, timing and the number of re-votes per credential are public. A voter who reuses a credential, for example one passkey, can be linked across elections ([ADR-0047](adr/0047-accepted-v1-limitations.md)).
- **No everlasting privacy.** Ballots stay public forever. Anyone who later obtains *t* shares can decrypt them (T31, [ADR-0045](adr/0045-key-material-excluded-from-backups.md)).
- **Late rejections under `single`.** A ballot still pending, or rejected after the end time, cannot be retried ([ADR-0047](adr/0047-accepted-v1-limitations.md)).
- **No-chain mode gives up public verifiability and privacy against Core.** The DB board is tamper-evident (hash-chained) but operated and signed by Core, attestation entries included. It is for development and tests only ([ADR-0035](adr/0035-no-chain-mode-for-tests-only.md)).

## 6. Hardening ideas and their status

| Idea | Addresses | Status |
|---|---|---|
| Benaloh challenge: the voter may ask to "audit" an encryption, which reveals its randomness for checking and is then discarded, before encrypting the real ballot | S11 cast-as-intended | After v1 ([ADR-0025](adr/0025-v1-ballot-feature-scope.md)) |
| Reproducible WASM builds with published build instructions | T1 | Adopted with a signed release manifest ([ADR-0044](adr/0044-signed-release-manifest.md)) |
| Coercion-resistant credentials (JCJ-style fake credentials, anonymous re-voting) | T10 | Research ([ADR-0046](adr/0046-revoting-coercion-limits.md)) |
| Per-attempt key deleted in the KMS (true crypto-shredding) | T31 | Not adopted; Core's share is excluded from backups instead ([ADR-0045](adr/0045-key-material-excluded-from-backups.md)) |
| Authority sign-off (multisig) on the eligibility root | T6 | Not adopted for now ([ADR-0020](adr/0020-eligibility-root-publish-only.md)) |
| Key resharing / proactive refresh in the threshold protocol | T8 | With the production backend ([ADR-0016](adr/0016-develop-on-insecure-dev-backend.md)) |
| Deleting the credential ↔ external ID mapping after `Finished` | T13 | Adopted, configurable ([ADR-0021](adr/0021-credential-lifecycle.md)) |
| Mandatory cipher-tally verification before partial decryption | T18 | Adopted via attestations ([ADR-0018](adr/0018-tally-attestations-before-decryption.md), [ADR-0033](adr/0033-attestations-re-verify-every-ballot.md)) |
| Verifier-signed attestations checked inside the decryption step, with verifier keys fixed in the DKG | T18, T26 | Not adopted for now ([ADR-0035](adr/0035-no-chain-mode-for-tests-only.md)) |
| Registrar signature on every registration | T6 | Considered in [ADR-0036](adr/0036-registration-integrity.md); not adopted |
| Append-only eligibility batches after unlock (late registration) | UX | Not adopted ([ADR-0041](adr/0041-registration-stays-before-starting.md)) |
