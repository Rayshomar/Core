# Paper-Alignment Review: the Foundations Paper and the Design

> **Status:** Review report · **Scope:** the [foundations paper](../foundations.md) compared with the design documentation at commit `e761ab1` (branch `8-api-redesign`): [overview](../overview.md), [security model](../security-model.md), ADRs 0001–0058 (since compacted into the [base architecture](../adr/Base_Architecture.md)), [protocols](../protocols/) and the four `Design.md` files · **Date:** 2026-10-12
>
> Terms and abbreviations: [overview §12](../overview.md#12-notation-and-glossary). This report uses the notation adopted in [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation): *q* attestations, key holders indexed by *k*, $\mathbf{c}_{\text{tally}}$. It compares and proposes; it changes nothing by itself. Each item the maintainers accept becomes an ADR or a callout in the paper, which cites the item's ID (for example `D1`). Decisions taken so far are in [§8](#8-resolution).
>
> Decision citations were rewritten on 2026-10-13 to the [base architecture](../adr/Base_Architecture.md) sections (BA-nn) that now hold the decisions of former ADRs 0001–0063 ([mapping](../adr/Base_Architecture.md#former-adr-numbers)). This report describes the design at the reviewed commit, so a cited section may already contain the change the report proposed.

---

## 1. How to read this report

- **IDs:**
  - `D`: a gap in the design that the paper reveals;
  - `A`: a property that only the paper names;
  - `C`: a callout proposed for the paper.
- **Severity, confidence and fix effort** are used as in the [2026-10-11 review §1](2026-10-11-security-ux-review.md#1-how-to-read-this-report).
- **Options** are listed with the recommended one first.
- **The paper is never edited.** Where the design has moved on, a callout is added after the paper's text, once approved ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation)).

## 2. Summary

The paper builds Rayshomar from first principles:
- it defines an election model ($\mathcal{V}$, $\mathcal{C}$, $\mathcal{A}$, $\Omega$, $\mathcal{P}$) and a catalog of 21 ideal properties;
- it derives the system in steps: $\mathcal{S}_0$ (blockchain), $\mathcal{S}_1$ (+ FHE), $\mathcal{S}_2$ (+ ZKP), $\mathcal{S}_3$ (+ multi-key FHE), and finally $\mathcal{S}_R$;
- it argues for splitting the system into an open-source Core and one or more Interfaces.

The design gives no such derivation, and its security model lists only the properties it aims for, not the ideal they fall short of.

**Where the design is ahead of the paper:**
- threshold key generation instead of multi-key FHE, which solves the paper's own remaining challenge that one absent authority blocks decryption;
- the decryption-oracle defence (tally attestations, `min_counted`);
- rule enforcement by sanitization;
- one deadline schedule;
- chain operators and sequencers;
- client obligations.

**Where the paper sees further:**
- post-quantum security of what is published (D1, D2);
- fairness (D3);
- the authorities' role in setting $\mathcal{P}$ (D4);
- accountability for censorship (D5);
- voting through any Interface (D6);
- neutrality of the maintainers (D7);
- verification that the bulletin board enforces, not attests (D8);
- rules for Interfaces (D9);
- the voter's own node provider (D10).

### 2.1 Items

| ID | Severity | Confidence | Item |
|---|---|---|---|
| [D1](#d1-harvest-now-decrypt-later-on-the-dkg-transport) | High | Likely | DKG payloads published under X25519 can be decrypted by a future quantum computer, exposing the DSK |
| [D2](#d2-quantum-adversaries-and-the-ballot-proofs) | Medium | Speculative | Whether the ballot proofs stay zero-knowledge against a quantum adversary is unknown |
| [D6](#d6-passkeys-bind-a-voter-to-one-interface) | Medium | Confirmed | Passkeys bind a voter to one Interface, which weakens T21's mitigation |
| [D4](#d4-authorities-do-not-approve-the-election-parameters) | Low | Confirmed | Authorities never see or approve $\mathcal{P}$ |
| [D5](#d5-censorship-by-the-relay-leaves-no-evidence) | Low | Confirmed | Censorship by Core-API's relay leaves no evidence |
| [D7](#d7-neutrality-of-the-maintainers) | Low | Confirmed | The release manifest's signers may all belong to the Core operator |
| [D9](#d9-no-way-to-check-a-client-against-the-obligations) | Low | Confirmed | No way to check a client against the client obligations |
| [D10](#d10-the-voters-own-node-provider) | Low | Confirmed | Clients need not let voters use their own node provider |
| [D3](#d3-fairness-is-not-stated) | Info | Confirmed | Fairness holds but is not stated, nor are its limits |
| [D8](#d8-verification-is-attested-not-enforced) | Info | Confirmed | Verification is attested by *q* verifiers, not enforced by the bulletin board |
| [D11](#d11-semantic-validity-is-proven-in-the-paper-and-sanitized-in-the-design) | Info | Confirmed | The paper proves $\mathbf{v}_i \in \Omega$; the design sanitizes |

## 3. Design gaps revealed by the paper

### D1 Harvest now, decrypt later on the DKG transport

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Likely | client, doc |

**Affected:** [key generation §4](../protocols/key-generation.md#4-message-transport) (point-to-point payloads, **Proposed:** X25519 + an AEAD); S1; T31; [security model §5](../security-model.md#5-limitations-and-non-goals) ("no everlasting privacy"); [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability). Paper: requirements of $\mathcal{S}_R$ (post-quantum FHE).

**Finding.**
- The paper asks for post-quantum primitives. TFHE is lattice-based, so the ballot ciphertexts on chain are believed to resist a quantum adversary.
- The DKG, however, sends private payloads between key holders. In a threshold DKG these carry secret-share material. Each payload is encrypted to the recipient's ephemeral X25519 key from round 0 and published through the BBSC, in calldata or on IPFS with its hash on chain.
- Anyone can record these payloads today. Once a cryptographically relevant quantum computer exists, X25519 falls, the payloads open, and the attacker can rebuild the DSK. That decrypts every ballot of the attempt, and ballots stay public forever ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)).
- §5 already says there is no everlasting privacy against someone who later obtains *t* shares. This path needs no share at all, only the public record.

**Why current mitigations miss it.** Destroying shares ([BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share), [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)) deletes the shares, but not the public transcript that encodes them.

**Options.**
1. **(Recommended) Hybrid post-quantum key encapsulation for DKG payloads.**
   - X25519 combined with ML-KEM-768 (FIPS 203), for example with the X-Wing combiner, followed by an AEAD.
   - Round 0 publishes both public keys, signed with the SSK.
   - Cost: about 1.2 kB more per round-0 key and about 1.1 kB more per payload.
   - The same check applies to any backend that publishes its own transport.
   - *Refines key generation §4, where the scheme is still Proposed; new ADR.*
2. **Accepted limit.** State it next to "no everlasting privacy". *Doc only.*
3. **Research item.** ❓ in key generation §8.

### D2 Quantum adversaries and the ballot proofs

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Speculative | research, doc |

**Affected:** S1; [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets); [data formats](../protocols/data-formats.md) (proofs on chain); [security model §5](../security-model.md#5-limitations-and-non-goals).

**Finding.**
- Ballot proofs are stored on chain next to the ballots.
- TFHE-rs's ZK-PoK is pairing-based (to be confirmed against the TFHE-rs source). A quantum computer breaks its *soundness*, but that matters only while the election is open: after the end, a forged proof gains nothing.
- *Privacy* is the long-term question:
  - if the proof is statistically zero-knowledge, it reveals nothing even to an unbounded adversary;
  - if it is only computationally zero-knowledge, a future quantum adversary might learn the encrypted values from the proof's commitments.
- This has not been checked.

**Options.**
1. **(Recommended)**
   - Add a ❓ to the security model and check whether the TFHE-rs proof is statistically zero-knowledge.
   - Record the post-quantum status of every published object: ciphertexts, proofs, DKG transcript, partial decryptions.
2. **No action.**

### D3 Fairness is not stated

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

**Affected:** [security model §3](../security-model.md#3-security-properties); [overview §11](../overview.md#11-security-summary). Paper: *Fairness*.

**Finding.**
- The paper's *Fairness* says no result may be revealed before the polls close.
- The design achieves this: ballots are encrypted, and the decryption window opens only in Finishing, after the tally attestations. But the property is never stated, so its two leftovers are not recorded either:
  - participation per credential, and so turnout, is public in real time;
  - the EvK is public, so anyone can add up the ballots at any time, and *t* colluding key holders (for example Core-API and *t* − 1 authorities) can decrypt that running sum before the end. Honest agents refuse outside the window.

**Options.**
1. **(Recommended)** Add fairness as a security property, with these leftovers. *Doc only.* (Item A1.)
2. Also hide turnout until the end. This needs anonymous submission and is out of reach for v1.

### D4 Authorities do not approve the election parameters

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | client, doc |

**Affected:** [key generation §4](../protocols/key-generation.md#4-message-transport) (round 0); [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters); [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions); [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility). Paper: *Election Initialization* ("Authorities set the Parameters $\mathcal{P}$").

**Finding.**
- In the paper the authorities set $\mathcal{P}$. In the design the Interface sets it and Core-API deploys it.
- In round 0, each authority's agent shows and signs only the party list, the verifier set, *q* and `min_counted`.
- The authorities never see the candidates, the ballot type and its parameters, the voting window, the re-voting policy, the ballot cap or the deadlines, yet their key shares secure exactly that election.

**Options.**
1. **(Recommended)**
   - The agent decodes $\mathcal{P}$ from the BBSC configuration and shows it, and the round-0 message signs its hash.
   - An authority that disagrees does not join, and the DKG aborts ([BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).
   - The eligibility list stays out, so [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) is unchanged.
   - *Refines [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters).*
2. **No change.** Taking part counts as acceptance.

### D5 Censorship by the relay leaves no evidence

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | Core, client |

**Affected:** T9; [ballot submission §2](../protocols/ballot-submission.md#2-aided-path-erc-4337) and [§5](../protocols/ballot-submission.md#5-verification-and-inclusion); [client obligations §5](../protocols/client-obligations.md#5-receipts-and-inclusion). Paper: *Accountability*.

**Finding.**
- The paper's *Accountability* asks that misbehavior be answerable with sufficient evidence.
- In the counting path, every action of Core-API is a signed on-chain transaction: statuses, tally and its own partial decryption.
- Relaying is the exception. If Core-API's bundler endpoint accepts an aided ballot and never forwards it, the voter can see that the ballot is missing on chain but cannot show that Core-API received it.

**Options.**
1. **(Recommended) A signed submission receipt.**
   - Core-API answers each accepted UserOp with a receipt signed by its operator key: the UserOp hash, the BBSC address and the time of receipt.
   - The client keeps the receipt with the payload hash.
   - A receipt for a ballot that is still missing after the end time is public evidence of censorship.
   - A refused receipt tells the client at once to use another bundler.
   - *New ADR; refines [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability).*
2. **No change.**

### D6 Passkeys bind a voter to one Interface

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | doc, client |

**Affected:** T21, T9; [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes); [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle); [wasm/Design.md §4](../../wasm/Design.md#4-module-signing); [eligibility §2](../protocols/eligibility.md#2-registration-state-ready); [client obligations §3](../protocols/client-obligations.md#3-registration-and-the-identity-mapping). Paper: *Rayshomar: Gluing Everything Together* ("an eligible voter could vote directly by Core or any Interface").

**Finding.**
- A WebAuthn credential is scoped to a relying-party ID, which is a domain. A synced platform passkey created on one Interface's domain works only there, and on origins that domain explicitly lists as related.
- Another Interface, a third-party client or `rayshomar-cli` cannot sign with it. A roaming security key used through CTAP2 is not bound this way, but the design recommends synced passkeys.
- Credentials cannot be replaced after Starting ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- So a voter who registered with an Interface's passkey can vote only through that Interface's page. That is exactly the dependence T21's mitigation ("use the open-source CLI instead") is meant to let them avoid.

**Options.**
1. **(Recommended)** Document the limit in T21 and the client obligations:
   - a client SHOULD tell voters that a passkey ties them to its domain;
   - voters who want an independent client register a CLI key or a wallet with a registration token.

   *Doc only.*
2. **In addition:** ❓ research a backup credential per leaf (two credentials, one counted ballot). This touches the leaf format and S3.
3. **No change.**

### D7 Neutrality of the maintainers

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Affected:** [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) (**Proposed:** "signed by a threshold of maintainer keys"); S9; T30; [overview §1](../overview.md#1-what-is-rayshomar) and [§6](../overview.md#6-actors-and-roles). Paper: *Neutrality*; *Rayshomar: Gluing Everything Together* ("who should lead this?").

**Finding.**
- The paper asks who leads an open-source Core, and requires the maintaining organization to stay neutral.
- The signed release manifest is the root of trust for code (S9, T30), but its signers are not defined.
- In the managed offering, one company may run the Interface, operate Core and maintain Core ([2026-10-11 review SEC-01 (d)](2026-10-11-security-ux-review.md#sec-01-the-page-host-can-read-or-impersonate-the-key-holders)).

**Options.**
1. **(Recommended)**
   - Record neutrality as a governance goal in the overview.
   - **Proposed:** the manifest's signer threshold includes at least one signer independent of the Core operator, for example an external auditor.
   - *Refines [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest).*
2. **Open question only:** a ❓ on governance.
3. **Out of scope.**

### D8 Verification is attested, not enforced

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | research, doc |

**Affected:** S4, S7, S8; T19; [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations), [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results). Paper: $\mathcal{S}_2$ step 2; *Voting process* and *Tally process* of $\mathcal{S}_R$.

**Finding.**
- The paper's bulletin board itself runs `VerifyBallot`, `VerifyPartialDecrypt` and `Combine`, so an invalid ballot or partial never enters the record.
- The design verifies off chain, because verifying TFHE proofs and combining partials on an EVM chain is far too expensive:
  - Core-API posts write-once statuses;
  - *q* approved verifiers attest the tally and the result.
- The price is twofold:
  - correctness rests on the *q* verifiers not all colluding with Core-API;
  - a false attestation is detected only after decryption (T19).

**Options.**
1. **(Recommended)**
   - State the trade-off in the security model and in the paper's callouts.
   - Record a ❓ research item: succinct on-chain verification, for example a zkVM proof that a batch of ballot proofs verifies, checked by the BBSC.
2. **State it only.**

### D9 No way to check a client against the obligations

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | client, doc |

**Affected:** [client obligations](../protocols/client-obligations.md); [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability). Paper: *Rayshomar: Gluing Everything Together* ("Interfaces should obey some measures to be allowed as valid interfaces").

**Options.**
1. **(Recommended) An open conformance test suite in Core.**
   - It covers encoding and validation vectors, SRI and manifest checks, and the receipt format.
   - Each client publishes its results.
   - There is no gatekeeping.
2. **An on-chain allow-list of client origins per election, enforced by the SAC through the WebAuthn origin.** This is real gatekeeping, but it locks out the CLI and wallets, and whoever edits the list controls who can vote.
3. **Nothing beyond the obligations.**

### D10 The voter's own node provider

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | client, doc |

**Affected:** [client obligations §4](../protocols/client-obligations.md#4-submission-paths) and [§5](../protocols/client-obligations.md#5-receipts-and-inclusion); T9, T21. Paper: *Rayshomar: Gluing Everything Together* ("the Interface must provide a way for voters to cast their ballot using their own custom NaaS").

**Finding.**
- The obligations ask clients to offer two bundlers (SHOULD), and they say an independent lookup is the stronger inclusion check.
- They don't ask clients to let voters supply their own endpoint.

**Options.**
1. **(Recommended)** Clients SHOULD let voters set their own RPC endpoint for the inclusion check, and their own bundler where the paymaster's sponsorship allows it. *Refines [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability).*
2. **The same, as a MUST.**
3. **No change.**

### D11 Semantic validity is proven in the paper and sanitized in the design

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

**Affected:** S4, S5; [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization); [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework). Paper: *Zero Knowledge Proofs*, notation of `Encrypt`.

**Finding.**
- In the paper, $\pi_i$ proves $\mathbf{v}_i \in \Omega$, and an invalid ballot is rejected when submitted.
- In the design, the proof covers only well-formedness and metadata binding. $\Omega$ is enforced by sanitization, so an invalid ballot counts as zero and nobody learns it, the voter included.
- [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization) considered a custom ZK circuit (its option 3) and rejected it, because no available proof system covers TFHE encryption.
- The consequences are already recorded ([2026-10-11 review UX-05](2026-10-11-security-ux-review.md#ux-05-silent-zeroing-puts-the-burden-on-every-client), [client obligations §2](../protocols/client-obligations.md#2-ballot-validation)).

**Options.**
1. **(Recommended)** A callout in the paper only (C6).

## 4. Properties

### 4.1 Responsibility

The paper does not say which side, Core or the Interface, must deliver each property.

| Paper property | Responsible | Design counterpart |
|---|---|---|
| Eligibility | Shared: the Interface decides who is eligible; Core enforces it | S2 |
| Privacy | Core, plus the voting client for its voter's own ballot (T21) | S1 |
| Coercion-resistance | Core (protocol), Interface (voter guidance) | T10, [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap); not provided |
| Ballot Validity | Core | S4, S5 |
| Integrity | Core and the chain | S6 |
| Uniqueness | Core, per credential; the Interface, one credential per person | S3 |
| Correctness | Core | S7 |
| Fairness | Core | — (D3) |
| Voter Verification | Core, plus the client's receipt | S6, S11, counted-list check |
| Universal Verification | Core | S8 |
| Transparency | Core (open source, on-chain records) | P4, P6, S9 |
| Auditability | Core | S8 |
| Distributed Trust | Core (protocol); the organizer chooses the authorities | P3, the collusion bound |
| Byzantine Resilience | Core | The collusion bound, liveness limits (§5) |
| Neutrality | Project governance, with hooks in Core | — (D7) |
| Robustness | Everyone | The threat model as a whole |
| Accountability | Core | Implicit: party-bound calls, named verifiers (D5) |
| Availability | Core, the Interface and the chain | S12 |
| Accessibility | **The Interface**; Core contributes the aided payment mode and device targets ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)) | — |
| Generality | Core | [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) |
| Cost-Effectiveness | Core and the Interface | [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), the fee estimate, the L2 default |

### 4.2 Same property, same name

Eligibility (S2), Privacy (S1) and Universal Verification (S8) now link to the paper in the security model.

The paper's *Privacy* is stronger than S1: "secret under any circumstances" includes everlasting privacy, which the design does not provide. The security model notes this, and callout C3 is to say what Rayshomar achieves.

### 4.3 Same property, different name (decided)

| Paper | Design before | Design now |
|---|---|---|
| Uniqueness | S3 One counted ballot per credential | S3 **Uniqueness** (one counted ballot per credential) |
| Correctness | S7 Counted-as-recorded | S7 **Counted-as-recorded** (correctness), keeping the cast-as-intended / recorded-as-cast / counted-as-recorded triad |
| Ballot Validity | S4 Ballot well-formedness, S5 Rule compliance without disclosure | S4 **Ballot validity: well-formedness**, S5 **Ballot validity: rules, without disclosure**. They stay separate because different mechanisms enforce them |
| Integrity | S6 Recorded-as-cast | S6 **Recorded-as-cast** (integrity); the statement now includes that a recorded ballot cannot be altered or removed |
| Voter Verification | S6, S11 | **Individual verifiability** (voter verification): S6 + S11 + the counted-list check |
| Availability | "Trusted for liveness", §5 | S12 **Liveness** (availability) |
| Distributed Trust | §2 "Collusion bound" | **Distributed trust (collusion bound)** |
| Auditability | S8 | Covered by S8. Attributing misbehavior to a party belongs to Accountability (A2) |
| Transparency | P4, P6, S9 | Linked; no new property |

### 4.4 Only in the paper

| ID | Paper property | Recommendation |
|---|---|---|
| A1 | Fairness | **Integrate** as a security property, with its two leftovers (D3). |
| A2 | Accountability | **Integrate:** misbehavior that breaks S2–S8 can be detected from public data and attributed to a party, because every action that affects the outcome is a signed on-chain transaction of a named party. Known gaps: T6 (undetectable stuffing), T21 (the voting page), relay censorship (until D5), DKG blame (depends on the backend). |
| A3 | Byzantine Resilience | **Integrate** as **Fault tolerance (Byzantine resilience)**, with three bounds: privacy against fewer than *t* corrupt key holders; correctness against any number of them (proofs and recomputation); liveness only with all *n* in the DKG and at least *t* at Finishing. |
| A4 | Coercion-resistance | **Integrate as a row marked "Not provided"** (re-voting resists only weakly, [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)), so the gap shows in the table and not only in §5. |
| A5 | Neutrality | **A governance goal, not a security property** (D7). Marked in the paper. |
| A6 | Robustness | **Exclude** as a single property: it is the threat model as a whole. In the paper's reference [6], "robustness" means tolerating faulty authorities, which is A3. Marked in the paper. |
| A7 | Accessibility | **Exclude from Core:** the Interface is responsible. Core contributes the aided payment mode and device targets ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)). Marked in the paper. |
| A8 | Generality | **A design goal** in the overview (ballot-type registry, [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)), not a security property. |
| A9 | Cost-Effectiveness | **A design goal** in the overview ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), the fee estimate, the L2 default), not a security property. |

### 4.5 Only in the design

These properties of the design are missing from the paper's catalog. Callout C3 is to add each one, with the argument for it:

- **Cast-as-intended** (S11): the device that encrypts could encrypt a different choice. Benaloh [1] is among the paper's references.
- **Code integrity** (S9): the paper requires it for $\mathcal{S}_R$ ("prove … they are using the same open-source implementation") but does not list it as a property.
- **Data minimization** (S10): breaking into Core reveals no identities.
- **Rule compliance without disclosure** (S5): nobody learns that a ballot was invalid, so being invalid cannot be used as a signal.
- **Receipt-freeness** (§5): weaker than coercion resistance, and the property of the paper's reference [2]. Not provided.
- **Everlasting privacy** (§5, T31): ballots stay public forever. Not provided.
- **Participation privacy** (§5): the paper sets anonymity aside, but who voted, when and how often is public per credential. Pseudonymity only.
- **Eligibility verifiability** (T6): anyone can check that only eligible credentials are in the root. Partly provided: by publication, not by a sign-off.

## 5. Notation (decided)

Settled in [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation); the reference table is [overview §12.4](../overview.md#124-notation).

### 5.1 Mapping

| Paper | Design | Note |
|---|---|---|
| $V_i$, $\mathcal{V}$, $N$; $C_j$, $\mathcal{C}$, $J$; $A_k$, $\mathcal{A}$, $K$ | Adopted | Key holders: $n = K + 1$, Core-API is party *n* |
| $\mathbf{v}_i$, $\Omega$, $\mathcal{P}$, $\mathcal{E}$ | Adopted | $\Omega$ is defined by the ballot type's `Valid` and can depend on the weight |
| $\mathbf{BB}$, $\lambda$ | Adopted | $\mathbf{BB}$ is the abstract board; the BBSC implements it |
| $\mathbf{c}_i$, $\pi_i$, $\mathbf{c}_{tally}$, $\mathbf{v}_{tally}$ | Adopted | $\mathbf{c}_i^{(s)}$ for the *s*-th submission; replaces `T` |
| $\delta_k$, $\pi_k$ | $\delta_k$, $\pi_k^{\text{dec}}$ | The superscript separates it from the ballot proof $\pi_i$ |
| *startTime*, *endTime* | $\tau_{\text{start}}$, $\tau_{\text{end}}$ | *t* is the threshold |
| $\mathbf{PK}$, $sk_{A_k}$, $vk$ | EK, $\mathrm{DSK}_k$, CRS and $\mathrm{VK}_k$ | The design's names are kept. $\mathbf{PK}$ is a concatenation only in multi-key FHE |
| $\mathbf{HA}$ (helper accounts) | SAC, PSC, DSC | The design's names are kept |
| — | *n*, *t*, *q*, *W*, $w_i$, $H(\cdot)$ | The design's own |

### 5.2 Clashes and how they were resolved

| Clash | Resolution |
|---|---|
| *i*: voter in the paper, key holder in the design | Voters keep *i*; key holders take *k*, as authorities do in the paper |
| *k*: authority index in the paper, attestation count in the design | The attestation count becomes *q*, in the base architecture too |
| $\pi_i$: ballot proof in the paper, decryption proof in the design | Decryption proof $\pi_k^{\text{dec}}$ |
| `T`: cipher tally, and threats T1–T32 | $\mathbf{c}_{\text{tally}}$ |
| Ballot types used *n* for candidates, *k* for bit widths | $J$ and $j$ for candidates, *ℓ* for bit widths, *ρ* for rank positions |
| One ballot per voter ($\mathbf{c}_i$) versus re-voting | $\mathbf{c}_i$ is the counted ballot; $\mathbf{c}_i^{(s)}$ the *s*-th submission |

### 5.3 Typesetting

The design docs use standard forms; the paper keeps its own:
- $\mathbf{v}_i$, not $\mathbf{v_{i}}$ (the index is not bold);
- $\mathcal{S}_0$, not $\mathcal{S_0}$;
- $\Omega$, not $\mathbf{Ω}$;
- `\text{tally}` in subscripts.

Mermaid diagrams use plain text.

## 6. The paper in docs and the proposed callouts

The paper lives at [`docs/foundations.md`](../foundations.md), byte-identical to the owner's source. Each callout:
- uses the form `> [!NOTE] Current design`, which renders as a callout on GitLab and in Obsidian and as a quote elsewhere;
- goes right after the text it updates;
- stays academic in tone, leaving technical detail to the overview and the security model.

None is added until approved.

| ID | After | Content |
|---|---|---|
| C0 | Top of the file | A title and the status block that every doc has; explains the callouts |
| C1 | *Authority* notation | The roles the paper merges: organizer (Interface), authorities, Core-API as one key holder, tally verifiers |
| C2 | *Ballot*, $\Omega$, $\mathcal{P}$, $\mathcal{E}$ notation | Encoding and `Valid`; weights; the further parameters in $\mathcal{P}$ (*t*, *q*, verifier set, `min_counted`, re-voting policy, ballot cap, deadlines); attempts |
| C3 | *Properties* list | Who is responsible (§4.1); the properties added from the design (§4.5); the excluded ones marked (§4.4); the note on everlasting privacy |
| C4 | The note on anonymity | Pseudonymity: participation is public per credential |
| C5 | Analysis of $\mathcal{S}_0$ | Trust in the chain: sequencers, forced inclusion, permissioned chains |
| C6 | ZKP notation | D11: the proof covers well-formedness; $\Omega$ is enforced by sanitization |
| C7 | $\mathcal{S}_2$, step 2 | D8: verification off chain, with *q* attestations, and why |
| C8 | Multi-Party Computation | Threshold DKG instead of multi-key FHE; Core-API holds one share; $t \ge 2$ |
| C9 | The Core/Interface split | The dependency rule, client obligations, the CLI; the passkey limit (D6) |
| C10 | The re-voting paragraph | A configurable policy; re-votes are public, so the protection is weak |
| C11 | Programmable accounts | ERC-4337: SAC, PSC, the DSC's budgets |
| C12 | *Election Initialization* | The distributed CRS, the locked BBSC, the eligibility root, the round-0 approvals (D4) |
| C13 | *Voting process* | Eligibility by Merkle proof, proof verification off chain, the ballot cap, receipts |
| C14 | *Tally process* | The decryption oracle and its defence (tally attestations, `min_counted`); Core-API's partial first; the attested result; deadlines; failed attempts |
| C15 | Requirements of $\mathcal{S}_R$ | The post-quantum status of each published object (D1, D2); the pinned hashes and signed manifest that let participants check the code |
| C16 | *implementation* | Why TFHE-rs's ZK-PoK, not PLONK or a STARK |
| C17 | *Remaining challenges* | The status of each: coercion (unchanged); all authorities needed (solved for decryption, still true for the DKG); device malware (Benaloh challenge later). New challenges from the design: everlasting privacy, participation privacy, trust in the voting page, attested instead of enforced verification, trust in the eligibility list |

## 7. Inconsistencies inside the paper

These are for the author to fix in the source if wanted. The copy in `docs/` stays as is.

- The introduction describes a Chapter 6, but the paper has five chapters.
- `PartialDecrypt` takes $(\mathbf{c}_{tally}, sk_{A_k})$ in the MPC section and $(sk_i, vk, \mathbf{c}_{tally})$ in the tally process. The index changes from $k$ to $i$.
- The tally check is called both `VerifyTally` and `VerifyDecrypt`.
- `Encrypt` returns $(\pi_i, \mathbf{c}_i)$ in the ZKP section and $(\mathbf{c}_i, \pi_i)$ later. In $\mathcal{S}_R$ it also gains an input $vk$.
- `VerifyBallot` takes $(vk, pk, \mathbf{c}_i, \pi_i)$ in the ZKP section and $(\mathbf{c}_i, \pi_i, vk)$ in the voting process.
- In the analysis of $\mathcal{S}_1$, "ballots are kept decrypted" should read "encrypted".
- The property list says *Audibility*; the analyses use *auditability*.

## 8. Resolution

| Item | Decision | Recorded in |
|---|---|---|
| Place of the paper | `docs/foundations.md`; the text is never edited, approved callouts are added | [BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) |
| Notation | The paper's indices; *q* for the attestation count; key holders indexed by *k* | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [overview §12.4](../overview.md#124-notation) |
| Property names (§4.3) | As recommended | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [security model §3](../security-model.md#3-security-properties) |
| This review | Kept in `docs/reviews/` | — |
| D1 | Option 3: research item; threat T33 stated | ❓ in [key generation §8](../protocols/key-generation.md#8-open-questions), [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), security model T33 |
| D2 | Option 1: ❓ on statistical zero-knowledge; post-quantum status of every published object | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [security model §5.1](../security-model.md#51-post-quantum-status-of-published-data) |
| D3, A1 | Option 1: Fairness becomes S13, with its leftovers | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation) |
| D4 | Option 1: the agent shows $\mathcal{P}$, round 0 signs `config_hash` | [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) |
| D5 | Option 1: signed submission receipts | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) |
| D6 | Options 1 and 2: the limit is documented; a backup credential per leaf is a research item | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) |
| D7 | Option 2: open question; neutrality stated as a governance goal (A5) | ❓ in [overview §1.1](../overview.md#11-goals-beyond-security), [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation) |
| D8 | Option 1: the trade-off is stated; succinct on-chain verification is a research item | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [security model §5](../security-model.md#5-limitations-and-non-goals) |
| D9 | Options 1 and 2: a conformance suite, and optional allowed origins per election (details **Proposed**; raw-key and wallet credentials unaffected) | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) |
| D10 | Option 1: clients SHOULD let voters set their own endpoints | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) |
| D11 | Option 1: a callout only | C6 |
| A2–A4 | As recommended: S14 Accountability, S15 Fault tolerance, S16 Coercion resistance (not provided) | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation) |
| A5–A9 | As recommended: neutrality a governance goal; generality and cost-effectiveness design goals; robustness and accessibility not Core properties | [BA-03](../adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [overview §1.1](../overview.md#11-goals-beyond-security) |
| C0–C17 | Approved and inserted | [foundations.md](../foundations.md) |

Every item of this report now has a decision. What remains open is marked ❓ or **Proposed** in the ADRs.
