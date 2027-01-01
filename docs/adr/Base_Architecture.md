# Base Architecture

> **Status:** Accepted · **Compacted:** 2026-10-13 from ADRs 0001–0063 (decided 2026-10-11 and 2026-10-12) · **Deciders:** Rayshomar-Core maintainers
>
> This file records the decisions of the design phase. Each section **BA-nn** is one topic and holds its **final** decision: where a former ADR was amended or refined by a later one, only the result is kept, and superseded alternatives appear in the section's *Context*. Each section lists the former ADRs it merges; the [table at the end](#former-adr-numbers) maps every former number to its section.
>
> Later decisions are separate ADR files, numbered from **ADR-0064** ([README](README.md)). A later ADR that changes a section changes only that section's status line, as for any accepted ADR. The docs cite either a BA section or a later ADR for each behavior.
>
> Notation: [overview §12.4](../overview.md#124-notation). Terms: [overview §12](../overview.md#12-notation-and-glossary).

## Index

| Section | Decision | Former ADRs |
|---|---|---|
| **Foundations** | | |
| [BA-01](#ba-01-decision-records-and-documentation) | Decision records and documentation structure | 0001, 0002, 0059 |
| [BA-02](#ba-02-design-principles) | Design principles P1–P6 are hard requirements | 0003 |
| [BA-03](#ba-03-paper-properties-and-notation) | The security model uses the paper's properties and notation, and states its limits | 0059, 0060 |
| **Cryptography** | | |
| [BA-04](#ba-04-homomorphic-sanitization) | Ballot rules are enforced by homomorphic sanitization; the invalid count is optional | 0004, 0024 |
| [BA-05](#ba-05-ballot-types-and-tally-width) | Extensible ballot types, additive only in v1; everyone checks the tally width | 0007, 0025, 0043, 0058 |
| [BA-06](#ba-06-threshold-key-backend) | Pluggable threshold keys, built on the `insecure-dev` backend until a production one is chosen | 0005, 0016 |
| [BA-07](#ba-07-core-api-key-share) | Core-API holds one key share, wrapped by a pluggable secret backend and never backed up | 0006, 0028, 0045 |
| [BA-08](#ba-08-native-key-holder-agent) | Key holders run a native key-holder agent with passphrase-encrypted share backups | 0032, 0019 (0017 superseded) |
| [BA-09](#ba-09-proof-setting-and-performance-targets) | Proofs favor voter devices; performance targets are set by benchmarks before v1 | 0031, 0048 |
| **Chain and contracts** | | |
| [BA-10](#ba-10-deployment-targets-and-chain-trust) | One bulletin-board abstraction; no-chain mode for tests; permissioned chains labelled; key holders choose their routes | 0008, 0035, 0052 |
| [BA-11](#ba-11-data-storage-and-availability) | Ballots stay on chain; large public objects on IPFS, pinned by verifiers and archived by Core-API | 0009, 0027, 0042, 0057 |
| [BA-12](#ba-12-signature-schemes) | P-256 first, secp256k1 and EOAs supported | 0010 |
| [BA-13](#ba-13-erc-4337-accounts-and-sponsorship) | Authorities use the SAC; calls name their leaf; the paymaster checks BBSC state | 0026, 0049, 0051 |
| [BA-14](#ba-14-deployer-contract) | The DSC has a configurable scope and is a Safe module with a budgeted operator | 0011, 0023 |
| **Life cycle** | | |
| [BA-15](#ba-15-election-attempts-and-transitions) | Attempts with Cancelled and Failed; the Interface requests transitions; a DKG abort ends the attempt | 0013, 0014, 0022, 0038 |
| [BA-16](#ba-16-deadline-schedule) | Deadlines form one schedule, set by benchmarks and above the forced-inclusion delay | 0053, 0040 |
| [BA-17](#ba-17-readiness-report) | Core-API reports election readiness; organizers get a pre-flight guide | 0054 |
| **Eligibility** | | |
| [BA-18](#ba-18-registration-and-eligibility) | Tokens, authenticated replacement, attempt-bound registration; the root is checked by publication | 0020, 0030, 0036, 0050 |
| [BA-19](#ba-19-credential-life-cycle) | Eligibility freezes at Starting; authorities are excluded only with confirmation; mapping retention includes backups | 0021, 0039, 0041, 0055 |
| **Voting and counting** | | |
| [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) | Configurable re-voting, write-once statuses, a per-credential ballot cap | 0012, 0024, 0040, 0046, 0049 |
| [BA-21](#ba-21-approval-of-the-election-parameters) | Authorities approve the election parameters, verifier set included, in DKG round 0 | 0061, 0034 |
| [BA-22](#ba-22-tally-attestations) | *q* ≥ 2 verifiers re-verify every ballot and attest the tally before decryption | 0018, 0033, 0034 |
| [BA-23](#ba-23-partial-decryption-and-attested-results) | Core posts its partial first; results are attested; `fail()` only for missing partials | 0037 |
| **Code and clients** | | |
| [BA-24](#ba-24-signed-release-manifest) | A signed release manifest of reproducible builds anchors official code | 0044 |
| [BA-25](#ba-25-native-cli-and-repository-layout) | A native CLI from the same crates; part-based repository layout | 0015, 0029 |
| [BA-26](#ba-26-client-obligations-and-portability) | Published client obligations, signed submission receipts, portable clients | 0055, 0062, 0063 |
| [BA-27](#ba-27-accepted-v1-limitations) | Accepted v1 limitations | 0047, 0056 |

## BA-01: Decision records and documentation

- **Status:** Accepted · Refined by [ADR-0064](0064-development-conventions-and-toolchain.md) · Amended by [ADR-0073](0073-conformance-tests-on-the-issue-branch-and-reviews-in-the-issue-mr.md) (point 4: conformance tests are a task on the issue branch, with no merge request of their own)
- **Date:** 2026-10-13; point 4 added 2026-10-15 by the project owner, as an update of this section rather than a new ADR
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0001, 0002, 0059 (where the paper lives; notation in ADRs)

### Context

Rayshomar-Core will be open-sourced and audited. Its decisions (cryptographic approach, chain targets, governance) are made before the code exists, and the reasons behind them get lost quickly. Reviewers and contributors need to know *why* the system looks the way it does, not only *what* it does.

The repository had template READMEs and loose `Design.md` notes. The documentation must explain the whole system, specify cross-cutting protocols and explain each part, without duplicating facts that belong in code. Options for the general document were: everything in `README.md`; `README.md` plus `ARCHITECTURE.md`; a `docs/` hub.

The project owner's academic paper defines Rayshomar's election model and ideal properties. It predates much of the design: it assumes multi-key FHE, on-chain proof verification and authorities who set the election parameters.

The design phase produced 63 ADRs in two days, many amending or refining earlier ones. Finding the current decision meant following chains of status lines, and ADRs before 0059 used older notation. Nothing was implemented yet, so the maintainers compacted them into this file.

### Decision

1. **Documentation structure:**
   - a short **`README.md`** that links to **`docs/overview.md`**, the general document (what Rayshomar and Core are, parts, life cycle, glossary);
   - **`docs/foundations.md`**, the owner's paper, as the academic complement to the overview. Its own text and references are never edited. Where the design has moved on, a callout (`> [!NOTE] Current design`) is added after the text it concerns, once the maintainers approve it ([paper-alignment review §6](../reviews/2026-10-12-paper-alignment-review.md#6-the-paper-in-docs-and-the-proposed-callouts));
   - **`docs/security-model.md`** for trust assumptions, threats and limits;
   - **`docs/adr/`** for decisions (point 2), and **`docs/reviews/`** for design reviews, whose finding IDs the decisions cite;
   - **`docs/protocols/`** for specs shared by several parts;
   - one **`Design.md`** per part (`src/`, `contracts/`, `wasm/`, `db/`) for explanation, and a **`README.md`** per part for build, run and test instructions.

   Reference material stays in the code: utoipa → Swagger, rustdoc → wasm-bindgen `.d.ts`, Solidity NatSpec → `forge doc`, SQL `COMMENT ON`. While a part is not implemented (📐), its design doc is the spec; once implemented, the doc links to the code instead of repeating details. Every section carries a status marker (✅ 🚧 📐 ❓).
2. **Decision records:**
   - The decisions of the design phase are this **base architecture**: one section per topic, in the format Context → Decision → Consequences after Michael Nygard.
   - Every later decision is an **ADR file** `NNNN-short-title.md` in `docs/adr/`, numbered from 0064, using [0000-template.md](0000-template.md).
   - An accepted section or ADR is not rewritten. A change of mind is a new ADR, and the status line of what it changes says *Amended by*, *Refined by* or *Superseded by* ([README](README.md)).
   - Each behavior in the docs points to the BA section or the later ADR that decided it.
   - The [README](README.md) indexes the base sections and every later ADR.
3. **Notation.** This file uses the paper's notation ([BA-03](#ba-03-paper-properties-and-notation)) throughout, so no translation of older letters is needed.
4. **From design to code.** The docs describe the target; code and tests show what is built. The gap between them is kept visible as follows:
   - **Requirement IDs.** Every testable normative statement (MUST, MUST NOT, SHOULD, SHOULD NOT) in `docs/protocols/` and `docs/security-model.md` starts with a stable ID in bold brackets, such as **[BS-07]**. The prefix names the document: `BT` ballot types, `BS` ballot submission, `EL` eligibility, `KG` key generation, `TD` threshold decryption, `DF` data formats, `CO` client obligations, `SM` security model. Numbers are never reused or renumbered. A requirement that a later ADR removes stays in place, struck through, with the ADR cited. Design docs cite these IDs, and so do code (rustdoc, NatSpec, SQL comments) and tests, always in the form `[BS-07]`, so one search finds the spec, the implementation and its tests.
   - **Status markers mean merged state.** ✅ Implemented: on `main`, with tests that cite the section's requirement IDs. 🚧 Partly implemented: on `main`, but not all of it. 📐 Designed: not implemented, or the code no longer matches since an ADR, written `📐 since ADR-NNNN`. ❓ Open question. Who is working on what is recorded in GitLab issues and merge requests, never in the docs.
   - **Who changes markers.** The merge request that implements a change updates its markers together with the code. The merge request of an ADR sets the markers of the built parts it invalidates back to 📐. Reviewers check both. A CI check of requirement-ID coverage (**Proposed**) will verify that every ID cited in code exists in the docs and that every ✅ section's IDs are cited by tests.
   - **Implementation impact.** Every ADR has an *Implementation impact* section ([template](0000-template.md)) that names the affected docs and requirement IDs, the built code that no longer matches, the migration of existing state, the criticality and the order. The planner turns it into issues without having to reconstruct the delta from the code.
   - **Conformance tests first for security-critical work.** For security-critical requirements (crypto, signature checks, access control, untrusted deserialization, key storage), the tests are written in their own issue and merge request, before the implementation and by a different session. That merge request adds the tests, citing the requirement IDs, with the minimal interface stubs they need to compile, and keeps them disabled until the implementation lands (`#[ignore = "pending #<issue>"]` in Rust, `vm.skip(true)` with the same note in Solidity), so `main` stays green. The implementation's merge request may only remove those markers; any other change to the conformance tests goes back to the planner.

### Consequences

- **Positive:**
  - Each kind of question has one obvious place to look, and facts are not duplicated once code exists.
  - Decisions are traceable and reviewable in merge requests.
  - The design phase's decisions read in one place, in their final form.
  - What is built, what is pending and what an ADR invalidated can be read from the docs and checked by a search for requirement IDs, without reading the code.
  - Security-critical code is checked against tests derived from the spec, not against tests written by the same session to confirm its own reading.
- **Negative:**
  - A small writing overhead per decision, and more files to keep in sync; `CLAUDE.md` lists which doc to update when each part changes.
  - How a base decision evolved is visible only in git history and in the reviews.
  - Requirement IDs must be assigned to every new normative statement, and each security-critical feature takes two merge requests.

### Related

- [Overview §13](../overview.md#13-documentation-map-and-conventions), [foundations.md](../foundations.md), [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md)

## BA-02: Design principles

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0003

### Context

Rayshomar-Core is meant to be trustworthy even to people who do not trust its operator. A few properties must hold across every part, and they need to be explicit so later designs can be checked against them.

### Decision

The following are **hard requirements** for all of Rayshomar-Core. A design that breaks one needs a new ADR.

| # | Principle |
|---|---|
| P1 | **No PII in Core.** Core stores only opaque external IDs supplied by the Interface. |
| P2 | **The chain is the source of truth.** The BBSC is authoritative; the Core DB is staging, cache and job state and must be rebuildable from the chain. In no-chain mode the DB board is the bulletin board. |
| P3 | **Core can't decrypt alone.** Core never sees plaintext ballots and holds at most one DSK share; *t* ≥ 2. |
| P4 | **Pinned WASM hashes.** The hashes of the WASM modules approved for an election are recorded on its BBSC, taken only from a signed release manifest ([BA-24](#ba-24-signed-release-manifest)). |
| P5 | **The Interface adapts to Core.** Core defines APIs, formats and protocols; clients follow them. What Core requires of clients is published in one document ([BA-26](#ba-26-client-obligations-and-portability)). |
| P6 | **Independently verifiable.** Every result can be re-verified by a third party from public data with open tools. |

### Consequences

- **Positive:** a clear yardstick for reviews and audits; supports the properties in the [security model](../security-model.md).
- **Negative:**
  - P1 means Core cannot help with identity-related support tasks; the Interface must.
  - P2 requires a chain indexer and idempotent processing.
  - P4 requires a release process that publishes module hashes.
- **Follow-ups:** the DB design contains no PII columns; the BBSC stores module hashes; Core-API refuses configurations with *t* < 2.

### Related

- [Overview §10](../overview.md#10-design-principles), [BA-07](#ba-07-core-api-key-share)

## BA-03: Paper properties and notation

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0059 (property names, notation), 0060

### Context

The [paper-alignment review](../reviews/2026-10-12-paper-alignment-review.md) compared the [foundations paper](../foundations.md) with the design. It found:

- **Different property names.** The security model and the paper name several of the same properties differently (review §4.3).
- **Clashing notation.** The paper's notation is more complete than the design's, but its indices clashed with it: *i* was a voter in the paper and a key holder in the docs; *k* indexed authorities in the paper and counted verifier attestations in the docs; $\pi_i$ was the ballot proof in the paper and the decryption proof in the docs; the cipher tally `T` clashed with the threat IDs (T1, T2, …). Options considered: adopt the paper's indices fully and rename the attestation count; adopt the paper's voter and candidate indices but give key holders a new letter; adopt only the paper's sets and objects.
- **Properties only the paper names** (review §4.4, A1–A9): fairness, accountability, Byzantine resilience, coercion resistance, neutrality, robustness, accessibility, generality and cost-effectiveness. Fairness holds but was unstated (D3).
- **Verification is attested, not enforced** (D8). The paper's bulletin board verifies proofs and combines partials itself; the design relies on *q* verifiers ([BA-22](#ba-22-tally-attestations)).
- **Quantum exposure of published data** (D1, D2): the DKG's point-to-point payloads are published under X25519, which a future quantum computer breaks, and whether the TFHE-rs ballot proofs stay zero-knowledge against such a computer is unknown.
- **Neutrality of the maintainers** (D7): who signs the release manifest is not defined.

### Decision

1. **Property names.** The security model uses the paper's names where both describe the same property, with a *Paper* column linking each property to the paper:
   - S3 **Uniqueness** (one counted ballot per credential);
   - S4 **Ballot validity: well-formedness** and S5 **Ballot validity: rules, without disclosure**;
   - S6 **Recorded-as-cast** (integrity), which includes that a recorded ballot cannot be altered or removed;
   - S7 **Counted-as-recorded** (correctness);
   - S12 **Liveness** (availability);
   - **Individual verifiability** (voter verification) as the combination of S6, S11 and the counted-list check;
   - **Distributed trust (collusion bound)**.
2. **Properties from the paper's catalog** ([security model §3](../security-model.md#3-security-properties)):
   - **S13 Fairness:** no partial result is revealed before voting ends. Leftovers: turnout per credential is public in real time; *t* colluding key holders can decrypt a running sum at any time.
   - **S14 Accountability:** misbehavior that breaks S2–S8 can be detected from public data and attributed to a party, because every action that affects the outcome is a signed on-chain transaction of a named party. Known gaps: T6, T21, and DKG blame (depends on the backend).
   - **S15 Fault tolerance (Byzantine resilience):** privacy holds against fewer than *t* corrupt key holders; correctness holds against any number of them; liveness needs all *n* key holders in the DKG and at least *t* at Finishing.
   - **S16 Coercion resistance:** **not provided**; re-voting resists only weakly ([BA-20](#ba-20-re-voting-statuses-and-ballot-cap)).
3. **Not security properties:**
   - **Generality** and **cost-effectiveness** are design goals, and **neutrality** is a governance goal, all stated in [overview §1](../overview.md#1-what-is-rayshomar). Who signs the release manifest stays open ❓ ([BA-24](#ba-24-signed-release-manifest)).
   - **Robustness** is the threat model as a whole.
   - **Accessibility** is the Interface's responsibility; Core contributes the aided payment mode and device targets ([BA-09](#ba-09-proof-setting-and-performance-targets)).

   The paper's callouts mark these.
4. **Attested verification is a stated limitation:** correctness rests on the *q* verifiers not all colluding with Core-API, and a false attestation is found only after decryption. Research item ❓: succinct on-chain verification, for example a zkVM proof that a batch of ballot proofs verifies, checked by the BBSC.
5. **Quantum exposure is threat T33**, "harvest now, decrypt later":
   - ❓ research into post-quantum encryption of DKG payloads, for example X25519 combined with ML-KEM-768 ([key generation §8](../protocols/key-generation.md#8-open-questions));
   - ❓ whether the TFHE-rs proofs are statistically zero-knowledge;
   - the security model lists the post-quantum status of each published object.
6. **Notation.** The design docs use the paper's notation and indices:
   - voters $V_i$ ($i = 1 \dots N$), candidates $C_j$ ($j = 1 \dots J$) and authorities $A_k$ ($k = 1 \dots K$);
   - key holders are the authorities plus Core-API, so $n = K + 1$, and Core-API is party *n*. Per-party values are $\mathrm{DSK}_k$, $\mathrm{VK}_k$, the partial decryption $\delta_k$ and its proof $\pi_k^{\text{dec}}$;
   - the number of verifier attestations is ***q***;
   - the ballot is $\mathbf{v}_i$, its ciphertext $\mathbf{c}_i$ and its proof $\pi_i$; with several submissions, $\mathbf{c}_i^{(s)}$ is the *s*-th;
   - the cipher tally is $\mathbf{c}_{\text{tally}}$ and its decryption $\mathbf{v}_{\text{tally}}$;
   - $\mathcal{E}$, $\mathcal{P}$, $\Omega$, $\mathbf{BB}$ and $\lambda$ as in the paper, and $\tau_{\text{start}}$, $\tau_{\text{end}}$ for the voting window (the paper writes *startTime*, *endTime*; *t* is the threshold);
   - EK, EvK, CRS, DSK and VK keep their names; the paper's $\mathbf{PK}$, $sk_{A_k}$ and $vk$ map to them.

   Symbols are written as LaTeX math with standard typesetting ($\mathbf{v}_i$, not $\mathbf{v_{i}}$); Mermaid diagrams use plain text (`c_tally`, `DSK_k`). [Overview §12.4](../overview.md#124-notation) is the reference table and links each symbol to its first appearance in the paper.

### Consequences

- **Positive:**
  - The paper and the design share one vocabulary, so the paper's reasoning can be read against the design.
  - The security model covers every property in the paper's catalog: as a property, as a limitation, or as a goal outside security.
  - Two threats the design had not named are recorded.
- **Negative:**
  - Math in the docs needs a renderer with math support (GitLab, VS Code and Obsidian have it).
  - S13–S15 add no mechanism; they state what the design gives, and its gaps. T33 has no mitigation yet.
- **Follow-ups:** the research items above; the review's open items ([review §8](../reviews/2026-10-12-paper-alignment-review.md#8-resolution)).

### Related

- [Security model](../security-model.md), [overview §12.4](../overview.md#124-notation), [foundations.md](../foundations.md), [BA-21](#ba-21-approval-of-the-election-parameters), [BA-26](#ba-26-client-obligations-and-portability)

## BA-04: Homomorphic sanitization

- **Status:** Accepted · Refined by [ADR-0071](0071-canonical-tally-computation.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0004, 0024 (invalid count)

### Context

A ballot must follow its type's rules, e.g. "choose at most 3 of 10" or "group sums between min and max". TFHE's ZK proof of knowledge (`ProvenCompactCiphertextList`) proves only that each encrypted value is well-formed within its declared bit width and is bound to given metadata. It **cannot** prove arithmetic rules across values.

The legacy prototype in `src/handlers/vote.rs` checked the rules by decrypting comparison results with a server-held `ClientKey`. That breaks ballot privacy and contradicts P3 ([BA-02](#ba-02-design-principles)).

Options considered:
1. **Homomorphic sanitization:** compute an encrypted validity bit and multiply it into the ballot.
2. Threshold-decrypt only the validity bit of each ballot: needs an authority round per ballot and reveals which ballots were invalid.
3. A custom ZK circuit proving the rules: strongest, but research-heavy, with no off-the-shelf support for TFHE ciphertexts.
4. Range proofs only, leaving rule enforcement as an open problem.

A further question was whether results should report how many ballots sanitization zeroed.

### Decision

1. For each counted ballot $\mathbf{c}_i$, Core-API evaluates the ballot type's validity predicate homomorphically, giving an encrypted bit $v_i = \mathrm{Valid}(\mathbf{c}_i)$.
2. It replaces the ballot by $\mathbf{c}_i' = v_i \cdot \mathbf{c}_i$ (or `select`), so an invalid ballot becomes an encryption of all zeros.
3. The cipher tally $\mathbf{c}_{\text{tally}}$ is the sum of all $\mathbf{c}_i'$.
4. A ballot's *verified* status records only that its ZK proof was checked (well-formedness and binding; [BA-20](#ba-20-re-voting-statuses-and-ballot-cap)). Validity predicates are defined per ballot type in [ballot-types.md](../protocols/ballot-types.md).
5. **The invalid-ballot count is configurable per election** (`report_invalid`). When enabled, the tally gets an extra entry $\sum (1 - v_i)$, an aggregate only.

### Consequences

- **Positive:**
  - No per-ballot decryption, and nobody learns which ballots were invalid.
  - The computation is deterministic, so anyone holding the public EvK can recompute the cipher tally from on-chain ballots (P6).
  - Transparency about invalid ballots where wanted.
- **Negative:**
  - Computing on ciphertexts needs the TFHE **server key (EvK)**, so key generation must produce an EvK as well as the EK, which makes the DKG heavier.
  - Sanitization costs several PBS operations per ballot, so Core needs scalable compute.
  - A voter gets no signal that their ballot was invalid, so the encryption module must validate choices on the client before encrypting ([client obligations §2](../protocols/client-obligations.md#2-ballot-validation)).

### Related

- [BA-05](#ba-05-ballot-types-and-tally-width), [BA-06](#ba-06-threshold-key-backend), [ballot-types.md](../protocols/ballot-types.md), [security model S5](../security-model.md#3-security-properties)

## BA-05: Ballot types and tally width

- **Status:** Accepted · Refined by [ADR-0065](0065-canonical-encodings.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0007, 0025, 0043, 0058

### Context

The legacy prototype hard-coded two election types: type 0 (0/1 entries with min/max per candidate group) and type 1 (share-weighted). Rayshomar intends to support every standard ballot type eventually.

- Elimination and pairwise ranked methods (IRV, STV, Condorcet) need multiple decryption rounds, very heavy FHE circuits, or a different encoding.
- A Benaloh challenge would give voters a cast-as-intended check (S11), but needs deterministic encryption from a seed. TFHE-rs 1.8.1 offers it as `build_with_proof_packed_seeded`, in Rust and in the JS API ([review FEAS-07](../reviews/2026-10-11-security-ux-review.md#feas-07-seeded-encryption-exists)).
- Core-API computes the tally width *W* at Starting and records it on the BBSC ([ballot types §1.2](../protocols/ballot-types.md#12-widening-and-overflow)). [Review SEC-11](../reviews/2026-10-11-security-ux-review.md#sec-11-nobody-checks-the-tally-width) found that nobody checked it: if *W* is too small, by mistake or on purpose, counts silently wrap around modulo $2^W$; the tally is deterministic, so verifiers reproduce the wrapped value and attest to it; and the decryption step checked only that $\mathbf{c}_{\text{tally}}$ had the recorded width. Options considered: everyone recomputes the minimum *W*; the BBSC checks *W* from counts in its configuration; a fixed, generous *W* per ballot type.

### Decision

1. **Registry.** A ballot type is a pluggable definition with:

   | Element | Meaning |
   |---|---|
   | `id` and parameter schema | e.g. candidates, groups, k-of-n, min/max, weight rules |
   | Encoding | How choices map to a vector of encrypted unsigned integers and their bit widths |
   | Client-side validation | Plain checks the encryption module runs before encrypting |
   | Homomorphic validity predicate | Used for sanitization ([BA-04](#ba-04-homomorphic-sanitization)) |
   | Tally function | Default: element-wise sum of sanitized vectors |
   | Result decoding | From the decrypted tally to the published result |

   Ballot types live in the shared `protocol` crate used by the WASM modules, Core-API and the CLI. The BBSC stores the type `id` and a hash of its parameters (`params_hash`). The catalog is specified in [ballot-types.md](../protocols/ballot-types.md).
2. **v1 ships additive ballot types only:** single choice, multi-choice (including weighting), score, and positional ranked (Borda). Elimination and pairwise methods are deferred.
3. **No Benaloh challenge in v1.** The encryption module keeps a hook for an "audit this encryption" mode, planned on seeded encryption, which TFHE-rs supports.
4. **Everyone checks the tally width.** Tally verifiers (`verify-tally`, `attest-tally`), `rayshomar-cli verify` and the key-holder agent each compute the minimum *W* from public data:
   - *N*: the number of voter leaves in the published leaf list;
   - `weight_max`: the largest weight in that list;
   - `value_max`: from the ballot type and its parameters, which each type defines precisely.

   If the recorded *W* is smaller, a verifier does not attest, the agent does not decrypt, and `verify` reports an error.

### Consequences

- **Positive:**
  - A new ballot type is one module plus one doc section; all parts agree on encoding by construction.
  - A smaller v1, and the state machine stays linear.
  - An overflowing tally can no longer pass the attestation gate; the check costs almost nothing.
  - Seeded encryption removes one unknown for cast-as-intended.
- **Negative:**
  - Bit widths must be chosen so tallies cannot overflow (*N* × `weight_max` × `value_max`).
  - No IRV, STV or Condorcet customers in v1; cast-as-intended relies on pinned WASM hashes only (S9).
  - Weights are public in the leaf list ([BA-27](#ba-27-accepted-v1-limitations)).
- **Follow-ups:**
  - Evaluate the pairwise-matrix encoding (additive; supports Condorcet methods) as the cheapest next step; ranked methods with non-additive tallies stay ❓.
  - Design the Benaloh challenge flow after v1.
  - Ballot-size limits ([BA-09](#ba-09-proof-setting-and-performance-targets)).

### Related

- [ballot-types.md](../protocols/ballot-types.md), [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption), [security model S11, T29](../security-model.md#4-threats-and-mitigations), [BA-22](#ba-22-tally-attestations)

## BA-06: Threshold key backend

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0005, 0016

### Context

Rayshomar needs threshold key generation (DKG) and threshold decryption for TFHE. No production-ready, clearly licensed implementation has been chosen:

- Zama has published threshold key generation and decryption MPC for TFHE as part of its Threshold KMS. It is open source, but its terms for commercial use must be verified.
- The research literature (e.g. IACR ePrint 2025/699) describes robust threshold protocols for TFHE.
- The legacy `wasm/Design.md` plan (Shamir-splitting a full `ClientKey` and recombining it in JS) is **not** a threshold scheme: one party holds the whole key at generation and again at recovery.

Whatever protocol is chosen must produce the EK, the EvK (needed for [BA-04](#ba-04-homomorphic-sanitization)) and the CRS for ZK proofs, and nobody may learn the full DSK or the CRS's secret randomness. Each candidate (Zama's Threshold KMS, an own implementation, a mix) needs weeks of evaluation, a license check or cryptographic engineering, while the contracts, Core-API, WASM modules and CLI must be built and tested end to end now.

### Decision

1. **A protocol-agnostic interface**, specified in [key-generation.md](../protocols/key-generation.md) and [threshold-decryption.md](../protocols/threshold-decryption.md):
   - **Setup:** parameters (TFHE parameter set, *n*, *t*, party IDs and their SPKs).
   - **Key generation:** round-based message exchange, with every message published on the BBSC or referenced from it by hash ([BA-11](#ba-11-data-storage-and-availability)).
   - **Outputs:** public EK, EvK, CRS and per-party verification data $\mathrm{VK}_k$; private $\mathrm{DSK}_k$, one per key holder.
   - **Threshold decryption:** `partial_decrypt` gives a partial decryption $\delta_k$ with its proof $\pi_k^{\text{dec}}$; `verify_partial` checks it; a public `combine` of at least *t* valid partials gives the plaintext.

   The WASM modules, Core-API and the contracts are built against this interface.
2. **All parts are built and tested on the `insecure-dev` backend**: one party generates an ordinary key and simulates shares. It sits behind a non-default build feature and is never present in released artifacts ([BA-24](#ba-24-signed-release-manifest)).
3. The BBSC records the `backend_id`, so an election run with `insecure-dev` is publicly identifiable, and `rayshomar-cli verify` flags it.
4. **The production backend is chosen before the first production election** and recorded in its own ADR.

### Consequences

- **Positive:** development is unblocked; the interface is exercised early, which shows whether it fits real protocols; the protocol can be swapped or upgraded later.
- **Negative:**
  - S1 (ballot privacy) and S7 (proofs of correct decryption) cannot be claimed until the production backend lands.
  - The interface may need revision once a real protocol's round structure is known.
  - Every authority must take part in every DKG round ([BA-27](#ba-27-accepted-v1-limitations)).
- **Follow-ups:**
  - production backend selection, including the license check of Zama's KMS;
  - whether CRS generation is part of the same ceremony;
  - robustness, blame handling and the proof format for partials;
  - key resharing;
  - the collusion bound the chosen backend actually achieves ([review SEC-07](../reviews/2026-10-11-security-ux-review.md#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model), T28).

### Related

- [key-generation.md §7](../protocols/key-generation.md#7-backends), [BA-07](#ba-07-core-api-key-share), [BA-08](#ba-08-native-key-holder-agent), [security model](../security-model.md)

## BA-07: Core-API key share

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0006, 0028, 0045

### Context

Core-API coordinates the DKG. It could act only as a coordinator, hold one share like an authority, or do either depending on configuration. A share makes Core a target, so it needs a key-encryption key (KEK), and Core also needs operator keys per chain. Deployments differ in which secret stores they have.

Core-API was to destroy its envelope-encrypted share when an attempt ends, by setting the database row to NULL. [Review SEC-13](../reviews/2026-10-11-security-ux-review.md#sec-13-crypto-shredding-is-defeated-by-backups) found that this does not destroy it: earlier DB backups still hold the wrapped share; with a long-lived KEK, a backup recovers it years later; and the ballots stay public forever, so a later leak of *t* shares decrypts every ballot of that election. The documents never said that there is no *everlasting privacy*. Options considered: a per-attempt key in the secret backend, deleted at the end; excluding key material from backups; documentation only.

### Decision

1. **Core-API is one of the *n* key holders** (party *n*) and holds **exactly one** DSK share in every attempt. It also coordinates the rounds. Core-API refuses any configuration with *t* < 2.
2. The share is **envelope-encrypted at rest** with a KEK kept outside the DB, and destroyed when the attempt reaches `Finished`, `Cancelled` or `Failed`.
3. **Pluggable secret backends.** Core-API uses one signer / key-wrapping interface for the KEK and its operator keys, with backends chosen per deployment: environment or file for development; Vault, cloud KMS or HSM adapters for production.
4. **The share never enters a DB backup.** **Proposed:** `key_material` rows of kind `core_dsk_share` live in a separate schema that backup jobs skip. Destroying the share at the terminal state therefore removes its only copy outside the secret backend's KEK.
5. **No everlasting privacy.** The security model states that anyone who later obtains *t* shares, for example from retained authority backups, can decrypt the ballots of that attempt.

### Consequences

- **Positive:**
  - Core is always online, so only *t* − 1 authorities need to show up for decryption, which helps liveness in small elections.
  - Works wherever Core is hosted, with the strongest protection each deployment has.
  - Routine backups no longer undo the destruction of Core's share; the limit is stated honestly.
- **Negative:**
  - **Core plus *t* − 1 authorities can decrypt anything**, individual ballots included. Organizers must understand that Core counts as a key holder; for high-stakes elections the docs recommend *t* ≥ 3.
  - Core becomes a target. The security of a deployment depends on its configured backend, and there are more adapters to build and test.
  - If the database is lost during an attempt, Core's share is lost with it. That is a liveness risk (T8), not a privacy one; choose *n* with a margin.
  - The backup rule is operational and must be enforced in every deployment's backup configuration.

### Related

- [src/Design.md §8](../../src/Design.md#8-keys-and-secrets), [db/Design.md §4](../../db/Design.md#4-tables), [security model §2, T31](../security-model.md#2-actors-and-trust), [BA-02](#ba-02-design-principles) (P3)

## BA-08: Native key-holder agent

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md), [ADR-0068](0068-v1-scope-archive-and-retention.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0032, 0019; 0017 (superseded, see *Context*)

### Context

Authorities could run DKG and partial decryption in a browser (WASM), in a native CLI or daemon, or on hosted nodes. The first decision (former ADR-0017) put both in the browser, inside the Interface's web page, through the `dkg` and `decryption` WASM modules, with tally verification delegated to verifiers and a native fallback if browser key generation proved infeasible. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found two problems with that:

- **[SEC-01](../reviews/2026-10-11-security-ux-review.md#sec-01-the-page-host-can-read-or-impersonate-the-key-holders):** the page around the WASM modules can read the unsealed DSK share, call `partial_decrypt` on any ciphertext, and, because the Interface also submits registrations, register its own keys in the authorities' place. Pinned WASM hashes do not help against the surrounding page, so the Interface could decrypt individual ballots without Core.
- **[FEAS-02](../reviews/2026-10-11-security-ux-review.md#feas-02-browser-threshold-key-generation-is-very-likely-infeasible):** production threshold key generation for TFHE, such as Zama's Threshold KMS, runs as server software, and key generation is its most expensive part. A browser tab is very unlikely to cope.

Options considered: a native agent; an independent open-source web app at a content-addressed URL; a sandboxed cross-origin frame; keeping the browser design and documenting that the Interface is trusted for privacy.

Separately, if too many key holders lose their share, the tally can never be decrypted (T8). Options for backups were: none (rely on a margin *n* > *t*), a passphrase-encrypted export, sealing under a synced passkey, or a future resharing protocol.

### Decision

1. Authorities run DKG and partial decryption in a **native key-holder agent**: `rayshomar-cli`, or a desktop application built from the same crates ([BA-25](#ba-25-native-cli-and-repository-layout)). The `dkg` and `decryption` crates are used there as native libraries.
2. The agent keeps the authority's SSK and $\mathrm{DSK}_k$ in its own encrypted keystore. They never pass through the Interface or a page it serves.
3. Authorities register their SPK **directly with Core-API using a one-time registration token** ([BA-18](#ba-18-registration-and-eligibility)). Core-API does not accept authority credentials submitted with the Interface's bearer token.
4. The agent reads the chain through an RPC endpoint the authority chooses and submits through bundlers it chooses ([BA-10](#ba-10-deployment-targets-and-chain-trust)). Before DKG round 0 it checks that its own SPK is in the on-chain party list and shows the SPK fingerprints of all parties, so the authorities can compare them with each other out of band. It also shows the election parameters for approval ([BA-21](#ba-21-approval-of-the-election-parameters)).
5. The agent signs authority UserOps itself; they travel the SAC/PSC path ([BA-13](#ba-13-erc-4337-accounts-and-sponsorship)), with large payloads in off-chain storage.
6. Before it decrypts, the agent makes the checks of [BA-22](#ba-22-tally-attestations) (attestations, `min_counted`), [BA-05](#ba-05-ballot-types-and-tally-width) (tally width) and [BA-24](#ba-24-signed-release-manifest) (release manifest). Tally verification itself stays with the verifiers.
7. The Interface may show status and reminders to authorities, nothing more.
8. **Share backups.** The agent offers a **passphrase-encrypted backup export** of the DSK share (memory-hard key derivation, e.g. Argon2id, plus authenticated encryption), which the authority stores offline. Import restores the share on a new device. Backups must be deleted when the attempt ends, and the agent reminds the authority to do so. Choosing *n* with a margin above *t* remains recommended.
9. **Proposed:** an unattended mode that follows the DKG rounds on its own; WebAuthn is not required for authorities.

### Consequences

- **Positive:**
  - The Interface can no longer read or misuse authorities' shares, and substituting an authority's key becomes visible in the fingerprint check.
  - Heavy key generation runs natively, where production backends run.
  - Authorities use the same code as the integration tests.
  - A lost or broken device no longer means a lost share.
- **Negative:**
  - Authorities must install software, and the agent must be released for common desktop platforms.
  - The fingerprint comparison is a manual procedure.
  - Voters still vote in the Interface's page, which therefore remains trusted for each voter's own ballot privacy and cast-as-intended (T21).
  - Each backup is an extra copy that can be stolen (T20). Its security depends on the passphrase and on the authority deleting it after the election.
- **Follow-ups:**
  - Packaging and signed releases of the agent.
  - **Proposed:** keep WASM builds of `dkg` and `decryption` only if a use for them appears.
  - An open-source voter client as an alternative to the Interface's page.
  - The backup file format (versioned, bound to `session_id` and party index).

### Related

- [Review SEC-01, FEAS-02, UX-02](../reviews/2026-10-11-security-ux-review.md), [key-generation.md §6](../protocols/key-generation.md#6-storing-dsk-shares), [threshold-decryption.md](../protocols/threshold-decryption.md), [wasm/Design.md §5](../../wasm/Design.md#5-module-dkg)

## BA-09: Proof setting and performance targets

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0031, 0048

### Context

TFHE-rs lets the prover choose `ZkComputeLoad`, which shifts work between building the proof (the voter's device) and verifying it (Core-API and verifiers). The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) then found two unbounded costs:

- **[UX-04](../reviews/2026-10-11-security-ux-review.md#ux-04-proving-on-low-end-phones):** a voter on a low-end phone downloads the TFHE WASM, the EK and the CRS and builds the ZK proof, possibly single-threaded. There was no target time and no ballot-size limit to match it. The browser thread pool needs COOP/COEP headers or a `coordinator.js` at the web root.
- **[FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-04-verification-cost-is-multiplied-across-parties):** every verifier re-verifies every relevant proof and repeats the sanitization ([BA-22](#ba-22-tally-attestations)), and the proof setting makes each verification heavier, so small independent verifiers may need server-class hardware.

### Decision

1. Ballots are proven with **`ZkComputeLoad::Verify`**: proving is lighter on the voter's device and verification is heavier on Core-API and verifiers. The setting is recorded in the BBSC configuration.
2. Before v1, the following are defined and checked by benchmarks:
   1. **Voter-device target.** Proof generation, including downloads, completes within a target time on a reference device class (values ❓).
   2. **Ballot-size limits.** The maximum candidates and ranks per ballot type are set so the voter-device target and gas costs ([BA-11](#ba-11-data-storage-and-availability)) hold.
   3. **Verifier target.** Re-verifying and tallying an election of a reference size completes within a stated time on published reference hardware (values ❓). The resulting verifier hardware requirements are published.
   4. **Proof setting.** Both `ZkComputeLoad` settings are benchmarked against targets 1 and 3; the setting is revisited if verification cost dominates.
   5. **Hosting requirements** for web clients (COOP/COEP headers or `coordinator.js` at the web root) are published as client obligations.
3. The same benchmarks set the default deadlines ([BA-16](#ba-16-deadline-schedule)).

### Consequences

- **Positive:** a better experience on low-end phones; ballot sizes and the proof setting are chosen on measured numbers; organizers and verifiers know what hardware they need.
- **Negative:**
  - Core-API, verifiers and auditors spend more CPU per ballot; full audits of large elections take longer.
  - Benchmarking work before v1; some large ballot configurations may be ruled out.

### Related

- [ballot-submission.md §1](../protocols/ballot-submission.md#1-the-ballot-payload), [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption), [ballot-types.md §3](../protocols/ballot-types.md#3-open-questions), [client obligations §1](../protocols/client-obligations.md#1-hosting-and-loading-modules)

## BA-10: Deployment targets and chain trust

- **Status:** Accepted · Refined by [ADR-0067](0067-bulletin-board-and-life-cycle.md), [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0008, 0035, 0052

### Context

Customers differ: some want a public chain for neutrality, some need a permissioned consortium chain, and development wants no chain at all. No-chain mode was first also meant for low-stakes elections.

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found that the chain, and whoever reports on it, is trusted for more than the security model said:

- **[SEC-03](../reviews/2026-10-11-security-ux-review.md#sec-03-the-decryption-window-check-trusts-whoever-supplies-chain-data):** the key holder's check that the tally was attested ([BA-22](#ba-22-tally-attestations)) is only as good as its source of chain data. On EVM targets, an RPC endpoint could lie about the window and the tally. In no-chain mode, Core-API signs every board entry, attestations included, so Core alone could fabricate *q* attestations and get an individual ballot decrypted. Options considered: verifier-signed attestations checked inside the decryption step; light-client proofs of BBSC state; restricting no-chain mode and documenting the RPC trust.
- **[SEC-17](../reviews/2026-10-11-security-ux-review.md#sec-17-sequencers-and-validators-control-time-and-inclusion):** on an L2, the sequencer decides which transactions get in and sets `block.timestamp` within the protocol's bounds, and forced inclusion through L1 typically takes hours. On a permissioned chain, the validators may be the organizer or the Core operator. Every deadline after voting ([BA-16](#ba-16-deadline-schedule)) depends on inclusion, so whoever controls the inclusion of authority partials can see them, combine them with Core's partial, which is posted first ([BA-23](#ba-23-partial-decryption-and-attested-results)), learn the result, and keep them out until `fail()` becomes allowed (T24). Two parties can be in this position: the operator of a permissioned chain, and Core-API when authority UserOps go only through its bundler. Options considered: rules plus a new threat entry; excluding permissioned chains from the privacy and integrity claims; documentation only. The maintainers combined the second option for permissioned chains with the rules of the first for public chains.

### Decision

1. **Targets:** public EVM L2s, public EVM L1, permissioned EVM chains, and a no-chain mode.
2. **One abstraction.** Core-API talks to the bulletin board only through a `BulletinBoard` abstraction with two implementations: **EVM** (all EVM targets) and **DB** (no-chain mode). The contracts are chain-agnostic EVM: they use chain features such as the P-256 precompile when present and fall back otherwise. The no-chain board is an append-only, hash-chained log in the Core DB, signed by Core ([data formats §6](../protocols/data-formats.md#6-no-chain-board-entries)).
3. **No-chain mode is for development, tests and demonstrations only.** Elections with real voters use an EVM target. A no-chain attempt is labelled as giving neither public verifiability nor privacy against Core. **Proposed:** Core-API marks no-chain elections as test elections in its API and in the board's configuration entry.
4. **Elections on permissioned chains are labelled** as giving **no privacy or integrity guarantee against the chain operator**, who can censor, reorder and skew time. Core-API's chain configuration declares each chain as public or permissioned. Core-API records the label in the BBSC configuration and reports it in its API and in the readiness report ([BA-17](#ba-17-readiness-report)).
5. **Key holders and verifiers choose their routes.**
   - They read the chain through an RPC endpoint they choose: their own node, or a provider independent of Core and the Interface. Core-API's index is a convenience only.
   - Key-holder agents send their UserOps through a bundler their operator chooses, with fallbacks, and never only through Core-API's bundler endpoint. If a message or partial is not included in time, the agent resubmits through another route.
   - Verifiers send their attestations through an RPC endpoint they choose.
6. **Deadlines exceed the forced-inclusion delay.** For each supported public chain, the maintainers measure and publish its forced-inclusion delay and timestamp drift. Every on-chain deadline ([BA-16](#ba-16-deadline-schedule)) must be longer than that delay plus a margin, so an authority can force its transaction in through L1 in time. Core-API refuses a configuration that violates this.
7. Verifier-signed attestations checked inside the decryption step are not adopted for now. They are the natural next step if RPC trust proves insufficient.

### Consequences

- **Positive:**
  - One code path for every election flow; tests can run without a chain.
  - The trust behind the attestation gate is explicit, with no protocol change.
  - On public chains, neither Core-API nor a sequencer can turn a valid result into a failure by holding back partials.
  - Organizers and auditors can see when an election relies on a chain operator.
- **Negative:**
  - The contracts cannot assume a particular EntryPoint deployment or precompile. Permissioned chains need their operator to provide an EntryPoint, a bundler ([BA-13](#ba-13-erc-4337-accounts-and-sponsorship)) and possibly a P-256 verifier.
  - Elections on permissioned chains lose their full guarantees; no-chain mode loses the low-stakes use.
  - A lying RPC provider, for example one colluding with Core, can still show a key holder a fake open window and tally (T26).
  - On some L2s the deadlines become hours long, which delays results; key-holder agents need bundler configuration.
- **Residual risks** (T32): a sequencer can still delay transactions up to the forced-inclusion delay, including ballots near the end of the voting window (T9); an L2 whose forced-inclusion path is unavailable gives no protection.
- **Follow-ups:** the measured values per supported chain; the label's format in the BBSC configuration.

### Related

- [Overview §7.1](../overview.md#71-deployment-targets), [contracts/Design.md §7](../../contracts/Design.md#7-deployment-targets), [src/Design.md](../../src/Design.md), [threshold-decryption.md §4](../protocols/threshold-decryption.md#4-result-attestation-and-failure), [security model §2, §5](../security-model.md#5-limitations-and-non-goals)

## BA-11: Data storage and availability

- **Status:** Accepted · Refined by [ADR-0068](0068-v1-scope-archive-and-retention.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0009, 0027, 0042, 0057

### Context

A proven encrypted ballot is several kilobytes and grows with the number of candidates. Contract storage is costly on L2s and prohibitive on L1. The options are calldata/events with a hash in storage, full contract storage, or off-chain data availability with a hash and pointer. EIP-4844 blobs expire after about 18 days, which conflicts with permanent verifiability (P6), and uploads proxied by Core would let Core silently drop data.

At first, the `offchain` strategy also covered ballots: the voter uploaded the bytes to IPFS and only a hash and URI went on chain. [Review SEC-10](../reviews/2026-10-11-security-ux-review.md#sec-10-off-chain-ballots-make-validity-depend-on-availability) found that this makes a ballot's validity depend on whether its bytes can be fetched. A self-pay voter can withhold them, or publish them only after Core has given up. Core and each verifier may then see different availability and derive different counted lists, and since every verifier re-verifies every ballot ([BA-22](#ba-22-tally-attestations)), the disagreement blocks the attestations. The counted set must be identical for everyone, and calldata is available to anyone with chain access. Options considered: ballots always on chain; a rule turning unfetchable ballots into final rejections; Core uploading the ballots it relays.

[Review FEAS-06](../reviews/2026-10-11-security-ux-review.md#feas-06-ipfs-pinning-is-not-permanent) then found that the remaining off-chain objects were pinned only by Core-API, while `rayshomar-cli verify` re-checks the DKG transcript ([BA-24](#ba-24-signed-release-manifest)) and the tally-width check needs the leaf list ([BA-05](#ba-05-ballot-types-and-tally-width)). If Core stopped operating, audits would break. Options considered: verifiers pin what they fetch, plus an archive from Core-API; a paid permanent archival layer; documentation only.

### Decision

1. **The storage strategy is configurable per election** and recorded in the BBSC configuration:

   | Strategy | Ballot bytes | Other large public objects |
   |---|---|---|
   | `calldata` | Transaction calldata and an emitted event | Calldata and events |
   | `storage` | Contract storage | Contract storage |
   | `offchain` | Transaction calldata and an emitted event | IPFS, with hash and pointer on the BBSC |

   In every strategy, each ballot's hash and status are in BBSC storage.
2. **Ballot bytes are always on chain**, in calldata (with an event) or in contract storage, never only off chain.
3. **The other large public objects** follow the strategy: CRS, DKG messages, the eligibility leaf list, the registration statistics, the cipher tally and partial decryptions. The EvK is always off chain.
4. **The off-chain layer is IPFS** (content-addressed). Objects are referenced on chain by `keccak256` hash and IPFS URI ([data formats §4](../protocols/data-formats.md#4-large-data-and-blob-references)). Each party uploads what it produces, for example authorities their DKG messages and partials. Voters upload nothing.
5. **Availability is checked before a step uses an off-chain object:** a DKG message that cannot be fetched counts as missing for its round; keys that cannot be fetched block `unlock()`; a tally or partial that cannot be fetched is not attested.
6. **Pinning.**
   - Core-API pins every IPFS object its elections reference.
   - `rayshomar-cli attest-tally` and `attest-result` pin, by default, every off-chain object they fetch. With *q* ≥ 2, that gives at least two copies independent of Core. Verifiers keep them for a period still to be set (❓). `rayshomar-cli verify` can pin as well (opt-in).
7. **Core-API archives each attempt.** When an attempt reaches a terminal state after deployment, Core-API exports an archive of every off-chain object its BBSC references, and pins it. Each object is checked against its hash on the BBSC, so the archive needs no trust and no on-chain reference. Core-API offers it to the Interface, verifiers and auditors. **Proposed:** IPFS's CAR format.
8. Blobs and a paid permanent archival layer are not adopted.

### Consequences

- **Positive:**
  - Each deployment target can use an economically sensible option.
  - Every party sees the same ballots, so validity is objective; voters need no IPFS endpoint; ballots stay verifiable as long as the chain's history is available.
  - Off-chain data is verifiable by hash and does not expire; nobody can censor another party's uploads.
  - Verification survives Core's shutdown, at low cost, because verifiers already fetch every object.
- **Negative:**
  - The indexer, verifiers and the CLI must support every strategy.
  - On Ethereum L1, ballots in calldata are expensive. Large ballots raise gas on every target, so ballot-size limits must account for it ([BA-09](#ba-09-proof-setting-and-performance-targets)).
  - Availability depends on pinning, and uploaders need an IPFS endpoint (a pinning service or gateway).
  - Verifiers carry storage costs; the EvK alone is tens to hundreds of MB per attempt. P6 holds only as long as someone keeps a copy.
- **Follow-ups:** gas estimates per strategy for the Starting fee check; which pinning services; the pinning period for verifiers; the archive format.

### Related

- [data-formats.md §4](../protocols/data-formats.md#4-large-data-and-blob-references), [ballot-submission.md §2.1](../protocols/ballot-submission.md#21-userop-contents), [src/Design.md §6](../../src/Design.md#6-background-workers), [security model S8](../security-model.md#3-security-properties), [BA-10](#ba-10-deployment-targets-and-chain-trust)

## BA-12: Signature schemes

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0010

### Context

Aided voters authenticate UserOps with an SSK. The Interface wants to manage SSKs with WebAuthn passkeys, which use P-256 (secp256r1). Ethereum's native curve is secp256k1, which `ecrecover` verifies cheaply everywhere. Self-pay voters already have a wallet (EOA).

### Decision

- Three credential kinds exist: **P-256 SPK** (preferred; raw signatures or WebAuthn assertions), **secp256k1 SPK**, and **EOA address** (self-pay; authenticated by `msg.sender`).
- The credential kind is part of the Merkle leaf ([eligibility.md](../protocols/eligibility.md)).
- The SAC verifies P-256 through the precompile where available (RIP-7212 on many L2s, EIP-7951 on Ethereum L1) and a Solidity verifier otherwise.
- A passkey ties its voter to the client's domain, and an election may restrict which origins may sign ([BA-26](#ba-26-client-obligations-and-portability)). Reusing a credential links elections ([BA-27](#ba-27-accepted-v1-limitations)).

### Consequences

- **Positive:** passkey-friendly UX; classic keys and wallets still work.
- **Negative:**
  - Parsing WebAuthn assertions (authenticator data, client data JSON) adds gas and code.
  - The fallback verifier is expensive on chains without a precompile.
- **Follow-ups:** the signing module supports both curves and the WebAuthn encoding.

### Related

- [wasm/Design.md §4](../../wasm/Design.md#4-module-signing), [contracts/Design.md §3](../../contracts/Design.md#3-sac-smart-account-contract)

## BA-13: ERC-4337 accounts and sponsorship

- **Status:** Accepted · Refined by [ADR-0064](0064-development-conventions-and-toolchain.md), [ADR-0068](0068-v1-scope-archive-and-retention.md), [ADR-0076](0076-paymaster-settlement.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0026, 0051, 0049 (party-bound calls)

### Context

Open points were how authorities put DKG messages and partials on chain, whether Core runs its own bundler, how the PSC is scoped, and how voters are spread over SACs. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) then found gaps in what the SAC, BBSC and PSC can tell apart:

- **[SEC-14](../reviews/2026-10-11-security-ux-review.md#sec-14-role-checks-rest-on-the-sac-alone):** authority calls all arrive from the shared SAC and carry no party, and `submitBallot` cannot tell a voter leaf from an authority leaf. The BBSC must count partials by party ([BA-23](#ba-23-partial-decryption-and-attested-results)), so one authority could post several partials and block `fail()`, and a SAC bug would let an authority vote. Options considered: leaf-bound authority calls; separate SACs per role; separate Merkle trees per role. Only the first lets the BBSC tell authorities apart.
- **[SEC-18](../reviews/2026-10-11-security-ux-review.md#sec-18-sponsored-gas-accounting-gaps):** the PSC pays for UserOps that pass validation but then revert on the BBSC: a second ballot under `single` while the first is pending, ballots after an early `stop()`, an authority partial sent before Core's.
- **[CONS-02](../reviews/2026-10-11-security-ux-review.md#cons-02-t12-is-stale):** the security model still said the SAC may only call `submitBallot`. A per-leaf sponsorship limit equal to the ballot cap for *every* leaf would stall the DKG, because an authority posts many more messages than that.

Options considered for sponsorship: the PSC reads BBSC state during validation, with per-role allowances; per-role allowances only, accepting gas wasted on reverted UserOps.

### Decision

1. **Authorities use the shared SAC/PSC path** with `role = authority`, sponsored by the DSC and signed by their agent with their SPK ([BA-08](#ba-08-native-key-holder-agent)). Large payloads use off-chain storage so UserOps stay small ([BA-11](#ba-11-data-storage-and-availability)).
2. **Bundlers.** Core-API forwards UserOps to NaaS bundlers for now, after pre-verifying ballots; running its own bundler comes later. Voters may use any other bundler, and key holders and verifiers choose their own routes ([BA-10](#ba-10-deployment-targets-and-chain-trust)).
3. **One staked PSC per DSC**, tracking per-election budgets internally. **Voters are spread over SACs** of a batch size set by benchmarks.
4. **Authority calls name their leaf.** Every BBSC function an authority calls takes the caller's `leaf` as its first argument, for example `postDkgMessage(leaf, round, to, data)` and `postPartialDecryption(leaf, data)`. The SAC checks that the call data carries the signer's leaf. The BBSC:
   - accepts an authority call only if `leaf` is in its party list, and records it under that party's index;
   - records at most one partial decryption per party, and counts partials by distinct party;
   - refuses `submitBallot` and `submitBallotDirect` for a leaf in the party list.
5. **PSC validation reads the BBSC.** ERC-7562 (STO-033) lets a staked paymaster read other contracts' storage during validation. `validatePaymasterUserOp` refuses to sponsor a UserOp that the BBSC's current state would refuse:
   - the BBSC phase allows the call: `Open` for ballots, `Locked` for DKG messages, `Tallying` with an open decryption window for partials;
   - under `single`, the leaf has no ballot that is pending or verified;
   - an authority partial comes after the operator's partial, and the party has not posted one yet.

   `TIMESTAMP` is banned during validation (ERC-7562 OP-011), so the PSC returns `validUntil` set to the end time for ballots, and to the current deadline for authority calls.
6. **Allowances per role.** The PSC classifies each UserOp by the BBSC function it calls and the leaf in its call data.
   - **Voter leaves:** at most `max_ballots_per_leaf` sponsored UserOps ([BA-20](#ba-20-re-voting-statuses-and-ballot-cap)).
   - **Authority leaves:** at most the number of messages the DKG backend needs per party, plus one partial decryption. Each backend declares that number along with its `backend_id`. **Proposed:** a small margin for retries (value ❓).
7. **Budget.** An election's sponsorship budget is sized as voters × `max_ballots_per_leaf` plus authorities × the authority allowance, priced at the target chain's gas. The fee formula itself stays ❓ ([overview §8.3](../overview.md#83-starting)).
8. Whether every target chain's bundlers accept these storage reads is checked before v1 ([review FEAS-05](../reviews/2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints), [contracts/Design.md §10](../../contracts/Design.md#10-open-questions)).

### Consequences

- **Positive:**
  - No wallets for authorities; less infrastructure to start with; one stake per DSC.
  - Partials are counted by party, so the `fail()` rule of [BA-23](#ba-23-partial-decryption-and-attested-results) is sound. Even with a SAC bug, a voter leaf cannot post as an authority, and an authority leaf cannot vote.
  - The common causes of reverted UserOps no longer drain the budget; authorities cannot run out of sponsorship halfway through the DKG; the budget has a bounded, explainable shape.
- **Negative:**
  - **Permissioned chains have no public bundlers**, so until Core runs its own, the chain's operator must provide one.
  - The SAC's validation must allow authority functions in addition to `submitBallot`; authority calls carry slightly more call data.
  - PSC validation is more complex and depends on bundlers accepting staked-paymaster storage reads, which varies by chain and provider.
  - A UserOp can still revert for reasons validation cannot see, for example two UserOps of one leaf in the same bundle.
- **Follow-ups:** Core's own bundler; the SAC batch size; Solidity and EntryPoint versions; the message count per backend; the retry margin; the bundler checks; the exact function and event layout, in NatSpec.

### Related

- [contracts/Design.md §2.3, §3, §4](../../contracts/Design.md#4-psc-paymaster-smart-contract), [ballot-submission.md §2.2](../protocols/ballot-submission.md#22-what-each-contract-must-check), [src/Design.md](../../src/Design.md), [security model T12](../security-model.md#4-threats-and-mitigations)

## BA-14: Deployer contract

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0011, 0023

### Context

The DSC deploys contracts and holds the funds that pay for an election. It could belong to one organization and be reused across its elections, exist per election, or be a single DSC run by the Core operator for everyone. Open points were how much Core's operator key may do, and whether the DSC can be upgraded.

### Decision

1. **Scope is chosen per organization or election:**

   | Scope | Owners (multisig) | Reuse |
   |---|---|---|
   | `organization` | The organization's chosen signers | All the organization's elections; SACs reusable |
   | `election` | The election's chosen signers | One election |
   | `operator` | The Core operator | All elections on that Core deployment |

   Core-API is **multi-tenant**: elections belong to an organization.
2. **Funds sit in an audited Safe multisig** owned by the DSC owners. The **DSC logic is a Safe module** the owners can replace, which makes the logic upgradeable without putting a proxy over the funds.
3. **Core's operator is budgeted:**
   - it may deploy and configure election contracts and fund the PSC deposit within per-election budgets the owners approved;
   - withdrawals, owner changes, budget approvals and module changes require the multisig.
4. Budgets are approved per election; approvals per period are not adopted. The fee estimate is available throughout Ready ([BA-17](#ba-17-readiness-report)).

### Consequences

- **Positive:** fits self-service customers, enterprise customers and managed offerings; reuses audited wallet code; the owners keep control of funds; Interface-driven elections still run without manual signing as long as a budget exists.
- **Negative:**
  - The DSC must support configurable owners and threshold. Core must track which DSC funds which election and run the fee check per DSC.
  - Owners must approve a budget before an election can start.
  - Module replacement is powerful and must be reviewed carefully.

### Related

- [contracts/Design.md §5](../../contracts/Design.md#5-dsc-deployer-smart-contract), [db/Design.md](../../db/Design.md)

## BA-15: Election attempts and transitions

- **Status:** Accepted · Amended by [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0013, 0014, 0022, 0038

### Context

The original life cycle had six states (Ready, Starting, InProgress, Stopped, Finishing, Finished). A cancelled election was to return to Ready after deleting its ballots and keys. But on-chain data cannot be deleted, and some failures, such as too few key holders at decryption, cannot be recovered.

Someone must trigger the manual transitions: start, early stop, cancel. The options were the Interface through Core-API; the Interface plus an on-chain authority quorum; or authorities only. It was also open whether anyone may trigger the time-based transitions, and in which states an attempt may be cancelled. Cancelling during Finishing could not hide a result (anyone can combine *t* public partials) and would allow "cancel after peeking".

An aborted DKG was first to return the same attempt to Ready. [Review CONS-01](../reviews/2026-10-11-security-ux-review.md#cons-01-the-starting-to-ready-retry-after-deployment) found that this contradicts the rest of the design: the DKG runs after the BBSC is deployed with the frozen eligibility root and configuration, so a retry needs a second BBSC; a retry on the same BBSC reuses the DKG `session_id`; and the abandoned BBSC would stay `Locked` with no on-chain record of the abort. Options considered: the abort ends the attempt; retrying the DKG in place; several BBSCs per attempt.

### Decision

1. **Attempts.** An election can have several attempts. Each has its own BBSC, keys and ballots, and the BBSC mirrors its phase on chain. Two terminal states exist per attempt, **Cancelled** and **Failed**. Re-running an election opens a **new attempt** in Ready with a fresh BBSC; registrations carry over or are reset ([BA-19](#ba-19-credential-life-cycle)).
2. **The Interface requests every transition through Core-API**, authenticated with its bearer token. Core-API carries it out on chain with its **operator role**, or the transition happens automatically on a deadline Core tracks. Independently, the BBSC enforces the voting window and the legal phase order. Every transition is emitted as an on-chain event and recorded in the Core DB audit trail. Two steps do not depend on the operator: the decryption window opens only with tally attestations ([BA-22](#ba-22-tally-attestations)), and anyone may post an attested result ([BA-23](#ba-23-partial-decryption-and-attested-results)).
3. **`close()` and `fail()` are operator-only.** The BBSC rejects ballots after the end time even if `close()` has not been called. `fail()` is allowed only for the missed deadlines of [BA-16](#ba-16-deadline-schedule), with the rule on partials of [BA-23](#ba-23-partial-decryption-and-attested-results).
4. **Cancellation only before voting ends:** in Ready, Starting and InProgress. From Stopped on, the only exits are Finished and Failed.
5. **Failures while Starting.**
   - A fee-check failure, which happens before deployment, returns the attempt from Starting to Ready, because no BBSC exists yet.
   - If the DKG cannot complete, Core-API calls **`abort(reason)`**, which moves the BBSC from `Locked` to `Failed`. The attempt becomes `Failed`, with the blame output recorded, and the election may open a new attempt.
   - Each attempt has exactly one DKG session; `session_id = keccak256("rayshomar/dkg/v1" ‖ chain_id ‖ bbsc_address)`.

### Consequences

- **Positive:**
  - On-chain history stays honest and complete; failures are explicit; every abort is on chain; one BBSC per attempt holds and no DKG session is reused.
  - Simple UX and operations, and a single governance model with no cancel-after-peeking.
- **Negative:**
  - The DB needs separate election and attempt records.
  - Authorities and voters trust the Interface and the Core operator for **liveness and timing** ([security model §2](../security-model.md#2-actors-and-trust)), not for privacy or tally correctness. If Core is unavailable, a closed-but-not-marked attempt or a stuck Finishing waits for Core; ballot safety is unaffected.
  - A DKG failure costs a new deployment and a new attempt, and participants must check whether their registration carried over.
- **Follow-ups:** a future ADR may require on-chain authority approval for sensitive transitions (cancel, early stop); Core's exact operator permissions on the BBSC, in NatSpec.

### Related

- [Overview §8](../overview.md#8-election-life-cycle), [contracts/Design.md §2.2](../../contracts/Design.md#22-phases), [key-generation.md §5](../protocols/key-generation.md#5-coordination-and-failure), [db/Design.md](../../db/Design.md), [BA-14](#ba-14-deployer-contract)

## BA-16: Deadline schedule

- **Status:** Accepted · Refined by [ADR-0067](0067-bulletin-board-and-life-cycle.md) · Amended by [ADR-0075](0075-fix-finishing-wire-formats-and-empty-tally.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0053, 0040 (the Stopped deadline)

### Context

Every ballot must have a final status before the tally, but Stopped had no deadline. [Review SEC-09](../reviews/2026-10-11-security-ux-review.md#sec-09-one-voter-can-stall-the-move-to-finishing) showed that one voter could stall it for days (the ballot cap of [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) bounds the work). [Review UX-09](../reviews/2026-10-11-security-ux-review.md#ux-09-missing-deadlines) found the deadlines after voting incomplete: the attestation deadline was ❓, the decryption and result deadlines had no length, and none had a default, so the time from the end of voting to the result was unbounded. Every deadline must also exceed the target chain's forced-inclusion delay ([BA-10](#ba-10-deployment-targets-and-chain-trust)).

Options considered: one schedule now, with values set by benchmarks; fixed default values now; per-election values with no defaults.

### Decision

1. **One schedule.** Every election has the following durations. They are recorded in the BBSC configuration, frozen at unlock and enforced on chain with `block.timestamp`.

   | Duration | Starts | Must be done | If missed |
   |---|---|---|---|
   | `dkg_round_secs` | Each DKG round opens | Every expected message of the round is posted | The DKG aborts and the attempt fails ([BA-15](#ba-15-election-attempts-and-transitions)) |
   | `verification_window_secs` | End time | Every ballot has a final status ([BA-20](#ba-20-re-voting-statuses-and-ballot-cap)) | **Proposed:** `fail()` with reason `verification_timeout` |
   | `attestation_window_secs` | `postTally` | *q* tally attestations ([BA-22](#ba-22-tally-attestations)) | `fail()` with reason `attestation_timeout` |
   | `decryption_window_secs` | The decryption window opens | *t* partials posted | `fail()` only if fewer than *t* partials were posted ([BA-23](#ba-23-partial-decryption-and-attested-results)) |
   | `result_window_secs` | The decryption window ends | *q* result attestations | **Proposed:** `fail()` with reason `invalid_partials` ([BA-23](#ba-23-partial-decryption-and-attested-results)) |

2. **Lower bound.** Each duration must exceed the target chain's forced-inclusion delay plus a margin ([BA-10](#ba-10-deployment-targets-and-chain-trust)). Core-API refuses shorter values.
3. **Defaults.** Core-API applies a default when the Interface sets no value. The defaults are set by the benchmarks of [BA-09](#ba-09-proof-setting-and-performance-targets), because verification and attestation time depend on verification throughput. **Proposed method:** the benchmarked time for the reference election on reference hardware, multiplied by a safety factor, and never below the lower bound. Values ❓.
4. An election may lengthen any duration.

### Consequences

- **Positive:**
  - The time from the end of voting to the result is bounded by the sum of the durations, and time in Stopped is bounded.
  - Every missed deadline has a defined outcome.
  - The BBSC, Core-API and the DB share one list of deadlines.
- **Negative:**
  - No numbers until the benchmarks exist.
  - A long forced-inclusion delay lengthens every step.
- **Follow-ups:** the default values; whether the **Proposed** failure reasons `verification_timeout` and `invalid_partials` are adopted.

### Related

- [Overview §8](../overview.md#8-election-life-cycle), [threshold-decryption.md](../protocols/threshold-decryption.md), [contracts/Design.md §2.1](../../contracts/Design.md#2-bbsc-bulletin-board-smart-contract), [db/Design.md §4.3](../../db/Design.md#43-election-core-owned), [security model §5](../security-model.md#5-limitations-and-non-goals)

## BA-17: Readiness report

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0054

### Context

[Review UX-08](../reviews/2026-10-11-security-ux-review.md#ux-08-organizer-friction) found that organizers face many steps without guidance, and later decisions added more: recruiting at least two independent verifiers with native hardware ([BA-22](#ba-22-tally-attestations), [BA-09](#ba-09-proof-setting-and-performance-targets)); choosing `min_counted`; confirming excluded authorities ([BA-19](#ba-19-credential-life-cycle)); distributing tokens in `token_only` elections ([BA-18](#ba-18-registration-and-eligibility)); getting authorities to install the key-holder agent and compare fingerprints ([BA-08](#ba-08-native-key-holder-agent)); scheduling a DKG with every authority present ([BA-27](#ba-27-accepted-v1-limitations)); and a Safe budget approval against a fee estimate that was computed only at Starting ([BA-14](#ba-14-deployer-contract)). Organizers learned about a missing piece only when a start was refused or the DKG failed.

Options considered: a readiness report plus an organizer guide; a guide and an early fee estimate only; additionally, budget approvals per period instead of per election.

### Decision

- Core-API offers a **readiness report** for each attempt in Ready, recomputed on request. Each check is marked *blocking* (a start request would be refused) or *warning*.
  - **Blocking:**
    - every authority has registered, or its exclusion was confirmed, and *t* ≤ *n* ([BA-19](#ba-19-credential-life-cycle));
    - the verifier set has at least *q* addresses, *q* ≥ 2, and does not include Core's operator ([BA-22](#ba-22-tally-attestations));
    - an approved budget covers the fee estimate ([BA-14](#ba-14-deployer-contract));
    - every deadline is at least the chain's lower bound ([BA-16](#ba-16-deadline-schedule));
    - the WASM digests and the DKG backend are in a signed release manifest ([BA-24](#ba-24-signed-release-manifest)).
  - **Warning:**
    - fewer registered voters than `min_counted`, in which case the result could never be decrypted ([BA-22](#ba-22-tally-attestations));
    - registration progress, as counts ([BA-19](#ba-19-credential-life-cycle));
    - registration tokens issued but not used;
    - the permissioned-chain label ([BA-10](#ba-10-deployment-targets-and-chain-trust)).
- The **fee estimate** is available throughout Ready, not only at Starting, so owners can approve the budget early. The formula stays ❓.
- An **organizer guide** with a pre-flight checklist, based on the same checks, is written together with the Interface team once the open values (fees, deadlines, verifier hardware) are known. It covers recruiting authorities and independent verifiers, installing the agent and comparing fingerprints, scheduling the DKG with every authority present, approving the budget, and deciding on carry-over for a new attempt.

### Consequences

- **Positive:**
  - Problems surface in Ready instead of at the start or during the DKG.
  - One set of checks feeds the Interface's UI and the guide.
  - Exclusions are less likely to be confirmed carelessly (T27).
- **Negative:** one more API to maintain; the guide waits for values that are still open.
- **Follow-ups:** the report's schema (Swagger); the guide.

### Related

- [Overview §8.2](../overview.md#82-ready), [src/Design.md §4](../../src/Design.md#4-api-surface-groups-only)

## BA-18: Registration and eligibility

- **Status:** Accepted · Refined by [ADR-0065](0065-canonical-encodings.md), [ADR-0066](0066-cryptographic-building-blocks.md) · Amended by [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0020, 0030, 0036, 0050

### Context

Core-API and the Interface together control the eligibility list, so they could inject fake credentials (ballot stuffing, T6). Preventive options considered first were an authority quorum signing the root, an authority objection window, and an Interface signature on the root. A participant using `rayshomar-cli` also needs to register without the Interface's UI, although only the Interface knows who the participant is.

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found more ways to abuse the registration channel:

- **[SEC-05](../reviews/2026-10-11-security-ux-review.md#sec-05-ballot-stuffing-through-absent-voters-and-replaced-credentials):** the channel, normally the Interface, can register key pairs it generated for eligible voters who never register themselves. The number of leaves stays within the electorate and those voters have nothing to look for, so publication cannot detect it. And because "the last registration wins", it can replace a voter's credential just before the freeze, locking the voter out. Core could do the same in its database; the proof of possession (PoP) shows that the registrant holds the key, not who they are. Options considered: authenticated replacement plus transparency and a token-only mode; a registrar signature on every registration; authority sign-off on the root; documentation only.
- **[SEC-16](../reviews/2026-10-11-security-ux-review.md#sec-16-the-proof-of-possession-is-not-fresh):** the registration message was not bound to an attempt, so after a reset meant to purge compromised credentials, anyone holding an old `(credential, PoP)` pair could register it again, and replacement authorizations inherited the gap. Options considered: adding the attempt number; a one-time challenge from Core-API; documentation only.

### Decision

1. **The registration message is bound to the attempt:**

   ```
   reg_msg = keccak256( "rayshomar/register/v1"
                      ‖ core_instance_id ‖ election_id ‖ attempt_no ‖ external_id
                      ‖ kind ‖ credential )
   ```

   Core-API accepts a new registration, or a replacement, only with a PoP made for the current attempt. A registration carried over to a new attempt ([BA-19](#ba-19-credential-life-cycle)) keeps its original PoP: Core-API stores the attempt number the PoP was made for and verifies against it. A one-time challenge is not adopted; it would add a round trip and stored nonces for little gain.
2. **One-time registration tokens.** The Interface issues a token bound to (election, external ID), with an expiry. Any client calls Core-API's registration endpoint directly with the token, the credential and the PoP. Core-API stores only the token's hash, accepts each token once, and learns no identity (P1). Authorities always register with a token ([BA-08](#ba-08-native-key-holder-agent)).
3. **Authenticated replacement.** Once a participant has a registered credential, Core-API accepts a replacement only with:
   - a signature by the currently registered credential over the new registration message `reg_msg_new` (**Proposed** format: domain tag `rayshomar/replace/v1`, [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation)), so it is bound to the attempt as well; or
   - a fresh one-time registration token.

   The Interface's bearer token alone can register a first credential, but not replace one.
4. **Registration mode** per election: `interface_or_token` (default) or `token_only`. With `token_only`, Core-API accepts registrations only with tokens, which the organizer distributes through its own channel. **Proposed:** in this mode Core-API returns the tokens encrypted to an organizer-supplied public key, so the Interface relays them without being able to read them.
5. **The eligibility root is guarded by publication.** At Starting, Core-API publishes, referenced from the BBSC:
   - the full leaf list and the voter and authority counts;
   - **registration statistics** per attempt: participants listed and credentials registered, for voters and authorities; registrations per channel (Interface or token); replacements; registrations in the last 24 hours before the freeze; authorities excluded ([BA-19](#ba-19-credential-life-cycle)). **Proposed:** the exact format in data formats.

   Participants check their own inclusion, and anyone can recompute the root and compare the counts with official numbers. Nothing gates Starting, and the authorities do not approve the eligibility list ([BA-21](#ba-21-approval-of-the-election-parameters)).
6. **Honest model.** The security model states that the registration channel is trusted for eligibility, and that registering credentials for absent voters cannot be detected; the statistics make bulk late registrations visible.

### Consequences

- **Positive:**
  - Direct participation without the Interface's UI, while identity stays with the Interface.
  - No extra step or party in Starting.
  - Silent replacement of a registered credential is impossible, and old PoPs and replacement authorizations cannot be replayed in a later attempt.
  - Bulk registrations shortly before the freeze are visible; organizers who do not want to trust the Interface for registration can bypass it.
- **Negative:**
  - A new endpoint and table; tokens must be delivered securely.
  - Ballot stuffing by the registration channel, or by Core plus the Interface, is detectable only after the fact, and only if someone compares counts (T6 residual).
  - A voter who loses their key before Starting needs a new token to replace their credential; in `token_only` elections, distributing tokens is the organizer's work.
  - A participant who registers the same key again after a reset must sign once more; clients need the attempt number, which Core-API provides.
- **Follow-ups:** revisit if customers need preventive control, for which authority sign-off of the root in DKG round 0 is the natural extension; the formats of the statistics and the replacement authorization.

### Related

- [eligibility.md §2–3](../protocols/eligibility.md#2-registration-state-ready), [data-formats.md §3](../protocols/data-formats.md#3-hashing-and-domain-separation), [db/Design.md](../../db/Design.md), [security model T6, T23](../security-model.md#4-threats-and-mitigations)

## BA-19: Credential life cycle

- **Status:** Accepted · Refined by [ADR-0067](0067-bulletin-board-and-life-cycle.md), [ADR-0068](0068-v1-scope-archive-and-retention.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0021, 0039, 0041, 0055 (mapping retention)

### Context

Three questions concerned registered credentials: whether they carry over to a new attempt after Cancelled or Failed; what happens when a voter loses their SSK after Starting; and how long Core keeps the `external_id ↔ credential` mapping (T13).

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) added:

- **[UX-01](../reviews/2026-10-11-security-ux-review.md#ux-01-voters-must-register-before-voting-starts):** voters must register in Ready and come back to vote in InProgress, which is a likely cause of large exclusion. Options considered: append-only eligibility batches after unlock, until a registration deadline; UX measures in the clients only; re-registration after a lost key only.
- **[SEC-08](../reviews/2026-10-11-security-ux-review.md#sec-08-unregistered-authorities-are-silently-dropped):** participants without a credential at Starting are excluded, authorities included, which silently changes who holds the key. With one of three configured authorities registered, *n* = 2 and *t* = 2, so Core plus that authority hold the whole key; with too few, *n* < *t* and the DKG fails after deployment. Options considered: refusing to start until every authority has registered; exclusion with explicit confirmation; documenting the risk only.
- **[PRIV-04](../reviews/2026-10-11-security-ux-review.md#priv-04-the-interface-keeps-the-identity-mapping):** Core's retention period erased only Core's live copy of the mapping; its DB backups kept it. (The Interface's own copy is covered by the client obligations, [BA-26](#ba-26-client-obligations-and-portability).)

### Decision

1. **Eligibility is fixed at Starting.** Append-only batches and re-registration after Starting are not adopted. Voters without a credential when Starting begins are excluded from the attempt.
2. **No SSK recovery after Starting.** Loss is prevented by preferring synced WebAuthn passkeys. A voter who loses their key cannot vote with the aided path in that attempt.
3. **Authorities are excluded only with confirmation.**
   - When a start is requested, Core-API checks that every configured authority has registered a credential.
   - If some have not, Core-API refuses the start and reports the missing authorities with the resulting *n*, *t* and collusion bound. The Interface may repeat the request with an explicit confirmation that excludes them.
   - **Proposed:** a scheduled start with missing authorities keeps the attempt in Ready and reports the problem until the authorities register or the Interface confirms.
   - Core-API refuses any configuration with *t* > *n* after exclusion.
   - The confirmation is recorded in the audit trail, and the number of excluded authorities is published with the registration statistics ([BA-18](#ba-18-registration-and-eligibility)).
4. **Clients prompt early.** Clients, the Interface first, are expected to register participants at invitation time, send reminders before the freeze with a countdown, and show each participant their registration status. Core-API exposes per-election registration progress as counts, in the readiness report ([BA-17](#ba-17-readiness-report)). This decision is revisited if turnout data shows large exclusion.
5. **Carry-over is decided by the Interface per new attempt:** keep registrations (participants may still replace them in Ready) or reset them.
6. **Mapping retention.**
   - Each election sets `mapping_retention_days` after Finished; 0 means erase at Finished. When it expires, Core erases `credential`, `pop` and the link to `external_id`.
   - DB backups that contain the mapping are kept for at most a stated backup retention period *B*. The mapping is completely erased only once every backup taken before the erasure has expired, so the **effective retention** is `mapping_retention_days` + *B*. **Proposed:** *B* ≤ 30 days.
   - Core-API reports the effective retention to the Interface, and the security model states it.

### Consequences

- **Positive:**
  - Flexible for different customers; the BBSC invariants stay intact, and registration cannot be timed after turnout is visible.
  - The set of key holders never shrinks without someone deciding it in view of the consequences.
  - Linkability can be minimized where required, and the mapping's real lifetime, backups included, is stated.
- **Negative:**
  - Voters who miss the freeze, or lose their key after it, cannot vote in that attempt.
  - An extra decision for organizers; a scheduled start may slip.
  - Short retention periods limit Core's ability to help in disputes; the effective retention is longer than the configured one by *B*.
- **Follow-ups:** the value of *B*.

### Related

- [eligibility.md](../protocols/eligibility.md), [db/Design.md §4.5, §5](../../db/Design.md#45-participant-core-owned), [security model T13, T27](../security-model.md#4-threats-and-mitigations)

## BA-20: Re-voting, statuses and ballot cap

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0012, 0024 (rejected ballots), 0040 (cap, newest first), 0046, 0049 (statuses)

### Context

Allowing voters to re-vote, with the last ballot counting, is a common way to reduce coercion; some elections instead require that a cast ballot be final. It was open what a *rejected* ballot (failed ZK proof) means under each policy.

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) then found:

- **[SEC-09](../reviews/2026-10-11-security-ux-review.md#sec-09-one-voter-can-stall-the-move-to-finishing):** a single self-pay voter, or one using another bundler, can submit tens of thousands of cheap ballots that Core's rate limits do not cover, each needing a heavy verification. **[CONS-03](../reviews/2026-10-11-security-ux-review.md#cons-03-never-costs-the-vote-versus-limits):** "a rejected ballot never costs the vote" already conflicted with the PSC's per-credential limit. Options considered: an on-chain cap on all submissions; a cap on rejected submissions only; off-chain rate limits only.
- **[SEC-15](../reviews/2026-10-11-security-ux-review.md#sec-15-verification-flags-are-not-write-once):** `postVerification` could overwrite a status. Under `single`, Core could reject ballot 1, let the voter submit ballot 2, then flip ballot 1 to `verified`. "Superseded" also had three meanings, so Core, verifiers, the CLI and the BBSC could derive different counted lists. Options considered: write-once statuses; corrections allowed until the tally, each logged; documenting the behavior.
- **[PRIV-01](../reviews/2026-10-11-security-ux-review.md#priv-01-re-voting-is-public-so-it-resists-coercion-only-weakly):** every ballot is linked to its credential on chain, so a coercer who learns the voter's credential can watch for a later ballot, and a coercer who takes the key can simply vote last. Options considered: documenting the limit; documenting it and researching stronger protection; presenting re-voting only as a way to change one's mind.

### Decision

1. **Re-voting policy.** Each election sets `revote_policy`, recorded in the BBSC configuration:
   - `single`: one ballot per credential counts, and a new one is accepted only after a rejection;
   - `last_counts`: each credential's newest verified ballot counts.

   Ballots are linked to credentials on chain, so selecting which ballot counts is public bookkeeping and needs no homomorphic selection.
2. **A rejected ballot does not cost the vote, up to the cap.** Under `single`, once a rejection is posted, the BBSC accepts a new ballot from the same leaf. Under `last_counts`, the newest verified ballot counts, falling back to an earlier verified one.
3. **Ballot cap.** The BBSC enforces `max_ballots_per_leaf` on every submission path (aided, self-pay, any bundler), counting every submission, rejected ones included. **Proposed:** default 10 (value ❓). The PSC's sponsorship limit for voter leaves equals the cap ([BA-13](#ba-13-erc-4337-accounts-and-sponsorship)).
4. **Ballot statuses are write-once.** A ballot record is `pending` from submission. Core-API then sets exactly one final status with `postVerification`:
   - `verified`;
   - `rejected(reason)`;
   - `skipped`: not verified, because a newer ballot of the same leaf is already `verified`. Core passes that newer ballot's index, and the BBSC checks that it belongs to the same leaf, is newer and is `verified`. `skipped` exists only under `last_counts`.

   The BBSC refuses any change to a final status.
5. **Newest first.** Under `last_counts`, Core-API verifies each leaf's ballots from newest to oldest; once one is verified, the leaf's older ballots are marked `skipped` without verification. Under `single`, a leaf has at most one non-rejected ballot anyway. Every ballot must have a final status within the verification window ([BA-16](#ba-16-deadline-schedule)).
6. **"Counted" and "superseded" are derived, never stored.** Every party computes the counted list from the final statuses with one rule:
   - `single`: the leaf's `verified` ballot;
   - `last_counts`: the leaf's newest `verified` ballot; the leaf's other ballots are *superseded*.
7. **Re-voting resists coercion only weakly.** The docs state that re-votes are publicly visible per credential and that a coercer holding the key can vote last, so re-voting helps only against a coercer who is present once and neither learns nor keeps the credential. The Interface tells voters this. **Research ❓:** coercion resistance beyond re-voting, for example JCJ-style fake credentials or anonymous re-voting with nullifiers; a result may later supersede points 1–2.

### Consequences

- **Positive:**
  - Coercion mitigation where wanted, finality where required.
  - Honest client bugs don't disenfranchise voters.
  - Verification work is bounded by *N* × cap.
  - A final status never changes, and everyone derives the same counted list.
  - Organizers and voters no longer overestimate what re-voting protects against.
- **Negative:**
  - How many times each credential re-voted is public.
  - Under `single`, a voter whose ballot is pending must wait for the result before retrying ([BA-27](#ba-27-accepted-v1-limitations)); a voter whose ballots are rejected as often as the cap allows cannot vote again, which honest clients should never reach.
  - Core-API cannot correct a wrong status. The verifiers then refuse to attest and the attempt fails at the attestation deadline ([BA-22](#ba-22-tally-attestations)).
  - Verification batches carry slightly more call data.
  - No stronger coercion protection in v1.
- **Follow-ups:** the cap's value; the exact function and event layout, in NatSpec; the coercion research.

### Related

- [ballot-submission.md §4–5](../protocols/ballot-submission.md#4-re-voting-and-rejections), [contracts/Design.md §2.3–2.4](../../contracts/Design.md#23-functions), [security model S3, T10, T12, T22, T25](../security-model.md#4-threats-and-mitigations)

## BA-21: Approval of the election parameters

- **Status:** Accepted · Refined by [ADR-0065](0065-canonical-encodings.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0061, 0034 (approval of the verifier set)

### Context

In the [foundations paper](../foundations.md#election-initialization) the authorities set the election parameters $\mathcal{P}$. In the design, the Interface sets them and Core-API deploys them.

The Interface first chose the verifier set and *q* alone, with *q* = 1 allowed. [Review SEC-04](../reviews/2026-10-11-security-ux-review.md#sec-04-the-interface-chooses-the-verifiers-and-k) found that a single party, for example the company that runs both the Interface and Core, could then name a verifier it controls and reopen the decryption-oracle attack (T18); "Core-API is not a verifier" can only exclude Core's operator address. Options considered: authorities approve the set with *q* ≥ 2; authorities act as the verifiers themselves; the Interface keeps choosing, with *q* ≥ 2 and published verifier identities.

Round 0 then approved only the party list, the verifier set, *q* and `min_counted`. The authorities never saw the candidates, the ballot type, the voting window, the re-voting policy, the ballot cap or the deadlines, although their key shares secure exactly that election ([paper-alignment review D4](../reviews/2026-10-12-paper-alignment-review.md#d4-authorities-do-not-approve-the-election-parameters)). Options considered: the agent shows $\mathcal{P}$ and round 0 signs its hash; no change, so that taking part counts as acceptance.

### Decision

1. The Interface **proposes** $\mathcal{P}$, including the verifier set (addresses), *q* and `min_counted` ([BA-22](#ba-22-tally-attestations)). Core-API records it on the BBSC at deployment; the verifier set, *q* and `min_counted` are also DKG session parameters.
2. Before round 0, each authority's key-holder agent reads the BBSC configuration through its own RPC endpoint and shows $\mathcal{P}$ in readable form:
   - the ballot type and its parameters, decoded and checked against `params_hash`;
   - the voting window, the re-voting policy, the ballot cap, `report_invalid`, the tally width, the deadline durations, the permissioned-chain label and any allowed origins ([BA-26](#ba-26-client-obligations-and-portability));
   - the party list with SPK fingerprints ([BA-08](#ba-08-native-key-holder-agent)), and the verifier set with any names the organizer supplied, *q* and `min_counted`.
3. **The round-0 message signs `config_hash`**, the hash of the whole BBSC configuration ([data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation)). An authority that does not approve does not join, the DKG aborts, and the attempt fails ([BA-15](#ba-15-election-attempts-and-transitions)).
4. The BBSC exposes `configHash()`. Its configuration is set once by `initialize` and has no setter, so what round 0 signs cannot change afterwards.
5. Before decrypting, the agent checks that the attestations come from the verifier set it approved ([BA-22](#ba-22-tally-attestations)).
6. The eligibility list is **not** part of what the authorities approve ([BA-18](#ba-18-registration-and-eligibility)).

### Consequences

- **Positive:**
  - No single party can appoint all attesting verifiers without the authorities seeing and accepting them.
  - The authorities share responsibility for the terms of the election they protect, as in the paper, and a misconfigured or manipulated election is caught before any key exists.
  - The signed approvals are on-chain evidence of who accepted which terms (S14).
- **Negative:**
  - More for each authority to review. Whether the verifiers are independent, and who stands behind an address, remains a social check.
  - One authority can veto an attempt over its parameters.
- **Follow-ups:** the canonical encoding behind `config_hash` (**Proposed:** `abi.encode` of the configuration struct); how the agent displays large ballot parameters; how the Interface presents verifier identities, and whether verifier names go on chain.

### Related

- [key generation §1, §4](../protocols/key-generation.md#4-message-transport), [wasm/Design.md §5](../../wasm/Design.md#5-module-dkg), [contracts/Design.md §2](../../contracts/Design.md#2-bbsc-bulletin-board-smart-contract), [security model T19](../security-model.md#4-threats-and-mitigations)

## BA-22: Tally attestations

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md), [ADR-0067](0067-bulletin-board-and-life-cycle.md), [ADR-0068](0068-v1-scope-archive-and-retention.md), [ADR-0071](0071-canonical-tally-computation.md) · Refined by [ADR-0075](0075-fix-finishing-wire-formats-and-empty-tally.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0018, 0033, 0034 (*q* ≥ 2)

### Context

A coordinator could post an individual ballot disguised as the cipher tally and trick key holders into decrypting it (T18). Core-API is the coordinator and also holds a share ([BA-07](#ba-07-core-api-key-share)). Recomputing the tally needs native FHE computation with the EvK, which the TFHE-rs WASM API lacks; key holders were first planned in the browser ([BA-08](#ba-08-native-key-holder-agent)), and the check was given to dedicated verifiers. A verifier at first only recomputed the tally from the counted list Core's statuses implied. The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found:

- **[SEC-02](../reviews/2026-10-11-security-ux-review.md#sec-02-verifiers-trust-the-verification-flags-posted-by-core):** Core alone could defeat the attestations: after the voting window, it rejects every ballot except one and posts a "tally" of that one ballot. Honest verifiers find a match and attest, and honest key holders decrypt that voter's ballot. Core could also reject a chosen subset, or accept a ballot with a bad proof.
- **[PRIV-02](../reviews/2026-10-11-security-ux-review.md#priv-02-there-is-no-minimum-anonymity-set):** even honestly, a tally of one or two ballots reveals how those voters voted.
- **[SEC-04](../reviews/2026-10-11-security-ux-review.md#sec-04-the-interface-chooses-the-verifiers-and-k):** with *q* = 1 and a verifier chosen by the Interface, one party could control the gate ([BA-21](#ba-21-approval-of-the-election-parameters)).

Options considered: re-verification with a minimum counted set; re-verification only; a challenge window for rejections; a cap on the share of rejected ballots.

### Decision

1. **Verification of the cipher tally is mandatory** and is provided by attestations from the verifier set approved by the authorities ([BA-21](#ba-21-approval-of-the-election-parameters)). **At least *q* ≥ 2** attestations are required. **Proposed:** *q* = 1 is accepted only with the `insecure-dev` backend, for development and tests. Core-API is never a verifier.
2. **An attestation covers the counted set, not only the arithmetic.** Before attesting, a verifier:
   - fetches the attempt's ballots and re-verifies the proof of every ballot that can affect the counted list: under `single`, every ballot of the leaf; under `last_counts`, the leaf's ballots from newest to oldest until the first valid one ([BA-20](#ba-20-re-voting-statuses-and-ballot-cap));
   - derives the counted list from its own results and the re-voting policy;
   - recomputes the sanitized tally from the on-chain ballots and the EvK (`rayshomar-cli verify-tally`), and checks the tally width ([BA-05](#ba-05-ballot-types-and-tally-width));
   - posts `attestTally(tally_hash)` only if both its counted list and its tally hash equal the posted ones.

   Verifiers send attestations through an RPC endpoint they choose ([BA-10](#ba-10-deployment-targets-and-chain-trust)), within the attestation window ([BA-16](#ba-16-deadline-schedule)). **Proposed:** from their own accounts; how verifiers submit is still ❓.
3. **The BBSC opens the decryption window** only after *q* attestations from the set for the posted `tally_hash`, and only if the counted list has at least `min_counted` entries. **Proposed:** a protocol-wide floor for `min_counted` (value ❓) that elections may raise but not lower.
4. **The key-holder agent checks the gate itself.** Through its own RPC endpoint, it checks that the window is open for exactly the tally it is about to decrypt, with attestations from the set it approved and at least `min_counted` counted ballots, and refuses otherwise.
5. **Proposed:** a verifier that finds a wrong status publishes a signed report (its own result per ballot index), so the disagreement is visible.

### Consequences

- **Positive:**
  - T18 is closed, and the check is enforced on chain rather than by convention.
  - Core can no longer shrink or reshape the counted set unless all *q* attesting verifiers lie.
  - Tallies too small to hide individual votes are never decrypted.
- **Negative:**
  - A new trusted party: if all *q* attesting verifiers collude with Core, T18 reappears (T19). Verification is attested, not enforced ([BA-03](#ba-03-paper-properties-and-notation)).
  - Organizers must recruit at least two independent verifiers with native compute and the EvK. Each verifies every relevant proof, which multiplies the verification cost ([BA-09](#ba-09-proof-setting-and-performance-targets)).
  - Finishing gains a step, so liveness also depends on *q* verifiers. A wrong status blocks decryption and the attempt fails at the attestation deadline: a liveness cost, but a visible one.
  - An election with fewer voters than `min_counted` cannot produce a result; the readiness report warns organizers ([BA-17](#ba-17-readiness-report)).
- **Follow-ups:** the floor value; published verifier hardware requirements; the format of verifier reports.

### Related

- [threshold-decryption.md §3](../protocols/threshold-decryption.md#3-tally-attestations), [contracts/Design.md](../../contracts/Design.md), [security model T18, T19, T22](../security-model.md#4-threats-and-mitigations), [BA-23](#ba-23-partial-decryption-and-attested-results)

## BA-23: Partial decryption and attested results

- **Status:** Accepted · Refined by [ADR-0067](0067-bulletin-board-and-life-cycle.md) · Refined by [ADR-0075](0075-fix-finishing-wire-formats-and-empty-tally.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0037

### Context

Posting the result was first an operator-only transition, and partial verification and `fail()` were operator-only and unchecked on chain. [Review SEC-06](../reviews/2026-10-11-security-ux-review.md#sec-06-core-can-see-the-result-first-and-force-a-re-run) found that Core could learn the result first and then turn the attempt into a failure, forcing a re-run, which defeats "no cancel after peeking" ([BA-15](#ba-15-election-attempts-and-transitions)). There were two ways:

- **Last mover.** Once *t* − 1 valid authority partials are public, Core combines them privately with its own share, sees the result, and withholds its partial until the deadline passes.
- **Invalid marking.** Core marks valid partials invalid and calls `fail()`.

Options considered: Core posts first, with open, attested result posting; Core posts first with a strict `fail()` but operator-only results; requiring that authorities alone can reach *t*.

### Decision

1. **Core commits first.** When the decryption window opens, Core-API posts its own partial decryption. The BBSC accepts authority partials only after the operator's partial is recorded, at most one per party ([BA-13](#ba-13-erc-4337-accounts-and-sponsorship)). Key-holder agents post their partials through routes they choose ([BA-10](#ba-10-deployment-targets-and-chain-trust)).
2. **Results are attested.** Verifiers check the proof of every posted partial, combine *t* valid ones, decode the result and post `attestResult(result_hash)`. Once *q* distinct verifiers of the approved set have attested the same result, **anyone** may call `postResult(result)`. The BBSC checks the hash and moves to Finished. Core-API normally does this; its `postPartialVerification` is informational and does not decide the outcome.
3. **`fail()` only for missing partials.** After the decryption deadline, `fail()` is allowed only if fewer than *t* parties posted a partial. **Proposed:** if *t* or more were posted but verifiers cannot attest a result because too many partials are invalid, `fail()` becomes allowed after the result deadline, with reason `invalid_partials` ([BA-16](#ba-16-deadline-schedule)).

### Consequences

- **Positive:**
  - Core cannot learn the result before committing its share, and cannot turn a valid result into a failure.
  - The result is attested before the attempt is Finished, not only checkable afterwards.
- **Negative:**
  - Verifiers are needed in a second step (small compute, but another liveness dependency).
  - Core can still block the decryption by never posting its partial, but only before it has seen anything. Core is already trusted for liveness.

### Related

- [threshold-decryption.md](../protocols/threshold-decryption.md), [contracts/Design.md §2.3](../../contracts/Design.md#23-functions), [security model T24](../security-model.md#4-threats-and-mitigations)

## BA-24: Signed release manifest

- **Status:** Accepted · Refined by [ADR-0066](0066-cryptographic-building-blocks.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0044; the open question on signers from 0060

### Context

Core-API writes the WASM digests and the DKG `backend_id` to the BBSC itself. [Review SEC-12](../reviews/2026-10-11-security-ux-review.md#sec-12-backend-id-and-wasm-digests-are-self-declared) found that nothing independent checked them: a self-hosting operator could build Core with `insecure-dev`, serve development modules, pin their digests and record a production `backend_id`; `rayshomar-cli verify` was to flag "unknown" digests, but no list of known digests existed; and `verify` did not re-check the DKG transcript. The paper also asks for neutrality, so who signs matters ([paper-alignment review D7](../reviews/2026-10-12-paper-alignment-review.md#d7-neutrality-of-the-maintainers)).

Options considered: a signed release manifest; an on-chain release registry; documentation only.

### Decision

- Every Rayshomar-Core release is built **reproducibly** in a pinned toolchain image, so anyone can rebuild it and compare digests.
- The maintainers publish a **signed release manifest** per release, listing:
  - the SHA-256 digest of every WASM artifact and JS glue file;
  - the digests of the `rayshomar-cli` / key-holder agent binaries;
  - the DKG backend IDs approved for production. `insecure-dev` is never among them.

  **Proposed:** the manifest is JSON, signed by a threshold of maintainer keys; format and key management ❓. ❓ Who signs, and whether one signer must be independent of the Core operator.
- Core-API pins on a BBSC only digests from a signed manifest.
- The key-holder agent and the CLI refuse an election whose pinned digests or `backend_id` are not in a manifest they trust. Voter clients are expected to do the same where they can.
- `rayshomar-cli verify` checks the digests and `backend_id` against the manifest, and re-verifies the DKG transcript with the declared backend.

### Consequences

- **Positive:**
  - Pinned hashes (P4) mean "the code the maintainers released", not "the code Core chose".
  - A development backend can no longer pass as production unnoticed.
- **Negative:**
  - A release process with reproducible builds, and key management for the signers.
  - Clients must ship with, or fetch, the maintainers' public keys.
  - A browser still cannot show voters which code ran (T21).

### Related

- [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving), [key-generation.md §7](../protocols/key-generation.md#7-backends), [security model T1, T30](../security-model.md#4-threats-and-mitigations), [BA-06](#ba-06-threshold-key-backend)

## BA-25: Native CLI and repository layout

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0015, 0029

### Context

Participants and auditors must be able to take part in, or verify, an election without the proprietary Interface (P5, P6), and developers need an easy test harness. The options were a native CLI, Node.js scripts over the WASM build, and a browser test page. The Rust workspace will contain Core-API, a shared `protocol` crate, the CLI and four WASM module crates.

### Decision

1. **`rayshomar-cli`** is a native Rust binary built from the **same crates** as the WASM modules; each module crate is both an `rlib` and a `cdylib`. Commands cover:
   - key generation and registration with a token ([BA-18](#ba-18-registration-and-eligibility));
   - self-pay voting, and checking a ballot's inclusion against a receipt ([BA-26](#ba-26-client-obligations-and-portability));
   - taking part in DKG and decryption as the key-holder agent ([BA-08](#ba-08-native-key-holder-agent));
   - tally and result attestation ([BA-22](#ba-22-tally-attestations), [BA-23](#ba-23-partial-decryption-and-attested-results));
   - **verifying an election end to end** (`verify`).
2. Full verification (recomputing the sanitized tally) is native-only, because TFHE-rs's JS/WASM API does not support FHE computation.
3. **Repository layout:** `src/` stays the Core-API crate at the workspace root; the shared crate goes in **`protocol/`** and the CLI in **`cli/`**; modules go in `wasm/<module>/`; `contracts/` and `db/` stay as they are.

### Consequences

- **Positive:** an open path to participate and audit; the primary integration-test harness; identical crypto code in browser and CLI; the layout matches the documented parts.
- **Negative:**
  - The CLI needs its own chain/RPC client.
  - The crate layout must separate pure logic from wasm-bindgen glue.
  - The root `Cargo.toml` is both a package and the workspace manifest, which is less conventional than a `crates/` directory.

### Related

- [WASM builds and serving](../../wasm/Design.md#8-building-and-serving), [native CLI design](../../cli/Design.md)

## BA-26: Client obligations and portability

- **Status:** Accepted · Refined by [ADR-0068](0068-v1-scope-archive-and-retention.md) · Amended by [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0055 (client obligations, bundlers), 0062, 0063

### Context

Several decisions left requirements on clients with no single place to find them: hosting headers ([BA-09](#ba-09-proof-setting-and-performance-targets)), early registration prompts ([BA-19](#ba-19-credential-life-cycle)), and voter guidance on re-voting ([BA-20](#ba-20-re-voting-statuses-and-ballot-cap)) and late rejections ([BA-27](#ba-27-accepted-v1-limitations)). The reviews found more:

- **[PRIV-04](../reviews/2026-10-11-security-ux-review.md#priv-04-the-interface-keeps-the-identity-mapping):** registration usually passes through the Interface, which therefore learns which person holds which credential, and through that their ballot timing and re-votes, for as long as it wants.
- **[UX-07](../reviews/2026-10-11-security-ux-review.md#ux-07-alternatives-to-cores-relay-are-impractical):** the security model told voters to switch to another bundler or self-pay if Core's relay censors them, but public bundlers usually need an account, and self-pay needs a funded wallet on the target chain, chosen at registration.
- **[D5](../reviews/2026-10-12-paper-alignment-review.md#d5-censorship-by-the-relay-leaves-no-evidence):** if Core-API's bundler endpoint accepts an aided ballot and never forwards it, the voter sees that the ballot is missing but cannot show that Core-API received it. Every other action of Core-API in the counting path is a signed on-chain transaction.
- **D6:** a WebAuthn credential is scoped to a domain, and credentials cannot be replaced after Starting, so a passkey voter can vote only through the Interface that created the passkey. That defeats T21's mitigation of using an independent client.
- **D10:** the obligations asked for two bundlers, but not for letting voters supply their own endpoint. **D9:** there was no way to check a client against the obligations, and no way for an election to restrict which clients serve it.

The paper expects one Core and many Interfaces, which voters can choose between. Options considered: for PRIV-04, client obligations plus a backup limit, token-only registration by default, or documentation only; for UX-07, an honest threat entry plus a recommendation to clients, a hard requirement on the Interface, or documentation only; for D5, a signed submission receipt or no change.

### Decision

1. **Client obligations.** Core publishes what every client, the Interface included, must and should do: [client-obligations.md](../protocols/client-obligations.md). A client that does not follow them loses the guarantees that depend on them. New client requirements are added there. Among them:
   - clients must not keep credentials or PoPs after registration, and must erase the link between a person and a credential no later than the election's retention period ([BA-19](#ba-19-credential-life-cycle));
   - hosting, validation and voter guidance as the decisions above require.
2. **Bundlers and endpoints for voters.** The security model states that most voters have no practical alternative to the Interface's relay. Clients should offer at least two independent bundlers, and should let voters set their own RPC endpoint for the inclusion check and their own bundler where the paymaster's sponsorship allows it. A voter can switch to self-pay by re-registering before the freeze.
3. **Signed submission receipts.**
   - For every UserOp that Core-API's bundler endpoint accepts after pre-verification, it returns a receipt: the UserOp hash, the BBSC address and the time of receipt, signed with the attempt's operator key over `keccak256("rayshomar/receipt/v1" ‖ user_op_hash ‖ bbsc_address ‖ received_at)`. Anyone can check it against the operator address on the BBSC.
   - **Proposed:** a refusal after pre-verification is signed the same way, with the reason.
   - The client must keep the receipt with the payload hash and include it in the receipt it shows the voter ([client obligations §5](../protocols/client-obligations.md#5-receipts-and-inclusion)).
   - A receipt for a ballot still missing from the BBSC after the end time is public evidence that the relay dropped it. An endpoint that gives no receipt tells the client at once to use another bundler.
   - `rayshomar-cli check-ballot` accepts a receipt and reports either "included" or "missing despite a receipt".
4. **Passkey binding is stated** in T21, the eligibility spec, the signing module and the client obligations. Clients should tell voters at registration that a passkey ties them to the client's domain. Voters who want an independent client register a CLI key or a wallet with a registration token ([BA-18](#ba-18-registration-and-eligibility)). Research item ❓: a backup credential per leaf (two credentials, one counted ballot).
5. **Conformance suite.** Core publishes an open conformance suite for clients: encoding and validation vectors, Subresource Integrity and manifest checks, and the receipt format. Each client publishes its results; Core does not gatekeep.
6. **Allowed origins, optional per election.** **Proposed** details:
   - $\mathcal{P}$ may list allowed client origins (`allowed_origins`); an empty list means no restriction;
   - the DSC registers the origins' hashes on the SAC together with the eligibility root (`origins[bbsc]`), so validation reads only the SAC's own storage (ERC-7562);
   - the SAC rejects a WebAuthn assertion whose `clientDataJSON` origin is not listed;
   - raw P-256 signatures (CLI keys) and secp256k1 or wallet credentials carry no origin and are not affected, so the CLI and self-pay stay open;
   - the list is part of $\mathcal{P}$, so every authority sees and approves it in round 0 ([BA-21](#ba-21-approval-of-the-election-parameters)).

### Consequences

- **Positive:**
  - One place states what Core expects of clients, and independent clients have a public yardstick.
  - The security model no longer overstates the alternatives to the relay.
  - Censorship by Core-API's relay becomes attributable (S14), and the voter learns at once when to switch routes.
  - Voters and organizers know which clients a credential can use; an organizer can limit passkey voting to clients it accepts, with the authorities' approval.
- **Negative:**
  - Core cannot enforce the obligations on the proprietary Interface; they are a published requirement.
  - A signature per accepted UserOp. Receipts cover only Core-API's endpoint, and prove receipt, not inclusion: a dropped ballot is still lost unless the voter can submit again before the end.
  - Allowed origins give the organizer power to exclude web clients, which works against neutrality, and they restrict only passkey voters: a web client that registers raw local keys through tokens is not stopped, so it is a policy, not a gate. Parsing `clientDataJSON` on chain costs gas.
- **Follow-ups:** keeping the obligations current as new ADRs add client requirements; the receipt's wire format, in the bundler endpoint's API; where the conformance suite lives and what it covers first; the gas cost of the origin check, measured with the [BA-09](#ba-09-proof-setting-and-performance-targets) benchmarks; the backup-credential research.

### Related

- [client-obligations.md](../protocols/client-obligations.md), [ballot-submission.md §2, §5](../protocols/ballot-submission.md#5-verification-and-inclusion), [eligibility.md](../protocols/eligibility.md), [contracts/Design.md §3](../../contracts/Design.md#3-sac-smart-account-contract), [security model T9, T13, T21](../security-model.md#4-threats-and-mitigations), [BA-12](#ba-12-signature-schemes)

## BA-27: Accepted v1 limitations

- **Status:** Accepted · Refined by [ADR-0068](0068-v1-scope-archive-and-retention.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Former ADRs:** 0047, 0056

### Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) raised six issues for which the maintainers chose to keep the design, state the limit and give guidance:

- **[PRIV-03](../reviews/2026-10-11-security-ux-review.md#priv-03-reused-passkeys-link-a-voter-across-elections):** a passkey's P-256 key is the voter's SPK, so a reused passkey links that voter's participation across elections and organizations. WebAuthn signatures on chain also carry the authenticator data and the origin. Considered: a new passkey per election; a per-election key derived from the passkey; documentation.
- **[UX-03](../reviews/2026-10-11-security-ux-review.md#ux-03-pending-verification-can-cost-the-retry):** under `single`, a ballot that skipped Core's pre-verification (self-pay, other bundlers) waits for asynchronous verification and blocks a retry, and a rejection posted after the end time leaves no retry. Considered: a status deadline with retry after it; clients checking their own proof; documentation.
- **[UX-02](../reviews/2026-10-11-security-ux-review.md#ux-02-authorities-must-stay-present-through-a-long-dkg):** the DKG needs every authority through every round, within round deadlines, and a dropout fails the whole attempt ([BA-15](#ba-15-election-attempts-and-transitions)). Considered: a required unattended agent with a scheduled ceremony; requiring a robust backend; both; no change.
- **[PRIV-05](../reviews/2026-10-11-security-ux-review.md#priv-05-public-weights-reveal-holdings):** in weighted elections, each credential's weight is in the published leaf list, so a shareholder vote reveals each credential's holding. Public weights make the weighted tally publicly recomputable, and the tally-width check needs them ([BA-05](#ba-05-ballot-types-and-tally-width)). Considered: weight buckets; encrypted weights with a proof of correct weighting (research); documentation only.
- **[PRIV-06](../reviews/2026-10-11-security-ux-review.md#priv-06-network-metadata):** Core-API's bundler endpoint sees the participant-scoped API key, the IP address and the ballot's timing together, and RPC and bundler providers see IP addresses next to leaves. Considered: operator guidance; a relay that strips IP addresses; documentation only.
- **[PRIV-07](../reviews/2026-10-11-security-ux-review.md#priv-07-self-pay-wallets-are-linkable):** a self-pay wallet links the ballot to the wallet's history and funding. Considered: recommending a fresh address; preferring the aided path; documentation only.

### Decision

The design stays as it is for v1. The security model states each limit, with this guidance:

1. **Cross-election linkability.** Reusing a credential links a voter's participation across elections. Clients may create a new passkey per election to avoid it, but nothing requires it.
2. **Late rejections under `single`.** A ballot still pending, or rejected after the end time, cannot be retried. Voters, and the self-pay clients they use, should vote well before the end. Aided ballots through Core-API's endpoint are pre-verified, so they are rejected before they reach the chain.
3. **DKG dropouts.** Every authority must take part in every DKG round within its deadline; a dropout aborts the DKG and the attempt. The agent's unattended mode stays **Proposed** ([BA-08](#ba-08-native-key-holder-agent)), and the production backend is not required to tolerate dropouts.
4. **Public weights.** The Interface may round weights into buckets before sending them to Core, trading precision for privacy. Core needs no change, and the tally-width check still works. Encrypted weights are not adopted, because they would break the public recomputation and the width check.
5. **Network metadata.** Core-API's bundler endpoint does not log client IP addresses, and request logs are kept briefly (**Proposed:** at most 7 days). The client obligations ask the Interface to do the same ([BA-26](#ba-26-client-obligations-and-portability)). No IP-stripping relay is added.
6. **Self-pay linkability.** Clients recommend a fresh wallet address for self-pay, and say that funding it can still link it.

### Consequences

- **Positive:** no new mechanisms in v1; the limits are visible to organizers, voters and auditors.
- **Negative:** the six risks remain. Organizers should plan the DKG with all authorities available, voters should vote early, and network metadata depends on operators following the guidance.

### Related

- [Security model §5](../security-model.md#5-limitations-and-non-goals), [ballot-types.md §1.3](../protocols/ballot-types.md#13-weighting), [client-obligations.md](../protocols/client-obligations.md), [BA-12](#ba-12-signature-schemes), [BA-20](#ba-20-re-voting-statuses-and-ballot-cap)

## Former ADR numbers

The design phase recorded its decisions as ADRs 0001–0063. Their files were removed when they were compacted here; git history before this file keeps them. Where an ADR was split, each part is listed.

| Former ADR | Title | Now in |
|---|---|---|
| 0001 | Record architecture decisions | [BA-01](#ba-01-decision-records-and-documentation) |
| 0002 | Documentation structure | [BA-01](#ba-01-decision-records-and-documentation) |
| 0003 | Core design principles (P1–P6) | [BA-02](#ba-02-design-principles) |
| 0004 | Enforce ballot rules by homomorphic sanitization | [BA-04](#ba-04-homomorphic-sanitization) |
| 0005 | Pluggable threshold key generation and decryption, protocol TBD | [BA-06](#ba-06-threshold-key-backend) |
| 0006 | Core-API holds one key share | [BA-07](#ba-07-core-api-key-share) |
| 0007 | Extensible ballot-type registry | [BA-05](#ba-05-ballot-types-and-tally-width) |
| 0008 | One bulletin-board abstraction for EVM chains and no-chain mode | [BA-10](#ba-10-deployment-targets-and-chain-trust) |
| 0009 | Configurable ballot-data storage | [BA-11](#ba-11-data-storage-and-availability) |
| 0010 | Signature schemes — P-256 first, secp256k1 supported | [BA-12](#ba-12-signature-schemes) |
| 0011 | Configurable deployer (DSC) scope | [BA-14](#ba-14-deployer-contract) |
| 0012 | Configurable re-voting policy | [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) |
| 0013 | Election attempts, Cancelled and Failed states | [BA-15](#ba-15-election-attempts-and-transitions) |
| 0014 | Interface-driven governance of transitions | [BA-15](#ba-15-election-attempts-and-transitions) |
| 0015 | Native CLI for direct participation and verification | [BA-25](#ba-25-native-cli-and-repository-layout) |
| 0016 | Develop on the insecure-dev key backend; choose the production backend later | [BA-06](#ba-06-threshold-key-backend) |
| 0017 | Key holders run DKG and decryption in the browser | Superseded by 0032; context of [BA-08](#ba-08-native-key-holder-agent) |
| 0018 | Tally attestations before threshold decryption | [BA-22](#ba-22-tally-attestations) |
| 0019 | Passphrase-encrypted DSK share backups | [BA-08](#ba-08-native-key-holder-agent) |
| 0020 | Eligibility root is verified by publication only | [BA-18](#ba-18-registration-and-eligibility) |
| 0021 | Credential life cycle — carry-over, loss and retention | [BA-19](#ba-19-credential-life-cycle) |
| 0022 | Who may close, fail and cancel | [BA-15](#ba-15-election-attempts-and-transitions) |
| 0023 | DSC as a Safe module with a budgeted operator | [BA-14](#ba-14-deployer-contract) |
| 0024 | Rejected ballots never cost the vote; invalid count is configurable | [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) (rejections), [BA-04](#ba-04-homomorphic-sanitization) (invalid count) |
| 0025 | v1 scope — no elimination methods; Benaloh challenge later | [BA-05](#ba-05-ballot-types-and-tally-width) |
| 0026 | ERC-4337 infrastructure — authorities via SAC, NaaS bundlers first, one PSC per DSC | [BA-13](#ba-13-erc-4337-accounts-and-sponsorship) |
| 0027 | IPFS for off-chain data, uploaded by clients | [BA-11](#ba-11-data-storage-and-availability) |
| 0028 | Pluggable secret backends for Core keys | [BA-07](#ba-07-core-api-key-share) |
| 0029 | Repository layout — keep part directories | [BA-25](#ba-25-native-cli-and-repository-layout) |
| 0030 | One-time registration tokens for direct registration | [BA-18](#ba-18-registration-and-eligibility) |
| 0031 | ZK proofs optimized for voter devices | [BA-09](#ba-09-proof-setting-and-performance-targets) |
| 0032 | Key holders run a native key-holder agent | [BA-08](#ba-08-native-key-holder-agent) |
| 0033 | Tally attestations re-verify every ballot, with a minimum counted set | [BA-22](#ba-22-tally-attestations) |
| 0034 | Authorities approve the verifier set; at least two attestations | [BA-22](#ba-22-tally-attestations) (*q* ≥ 2), [BA-21](#ba-21-approval-of-the-election-parameters) (approval) |
| 0035 | No-chain mode for development and tests only; key holders choose their RPC | [BA-10](#ba-10-deployment-targets-and-chain-trust) |
| 0036 | Registration integrity — authenticated replacement, statistics, token-only elections | [BA-18](#ba-18-registration-and-eligibility) |
| 0037 | Core posts its partial first; results are posted with verifier attestations | [BA-23](#ba-23-partial-decryption-and-attested-results) |
| 0038 | A DKG abort ends the attempt | [BA-15](#ba-15-election-attempts-and-transitions) |
| 0039 | Authorities missing at Starting are excluded only with confirmation | [BA-19](#ba-19-credential-life-cycle) |
| 0040 | Per-credential ballot cap, newest-first verification and a Stopped deadline | [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) (cap, newest first), [BA-16](#ba-16-deadline-schedule) (deadline) |
| 0041 | Registration stays before Starting; clients prompt early | [BA-19](#ba-19-credential-life-cycle) |
| 0042 | Ballots stay on chain; IPFS only for large public objects | [BA-11](#ba-11-data-storage-and-availability) |
| 0043 | Verifiers and key holders recompute the minimum tally width | [BA-05](#ba-05-ballot-types-and-tally-width) |
| 0044 | A signed release manifest anchors official code | [BA-24](#ba-24-signed-release-manifest) |
| 0045 | Core's key share is excluded from backups; no everlasting privacy | [BA-07](#ba-07-core-api-key-share) |
| 0046 | Re-voting resists coercion only weakly; research stronger protection | [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) |
| 0047 | Accepted v1 limitations — cross-election linkability, late rejections, DKG dropouts | [BA-27](#ba-27-accepted-v1-limitations) |
| 0048 | Performance targets for voter devices and verifiers, set by benchmarks before v1 | [BA-09](#ba-09-proof-setting-and-performance-targets) |
| 0049 | Authority calls name their party; ballot statuses are write-once | [BA-13](#ba-13-erc-4337-accounts-and-sponsorship) (party-bound calls), [BA-20](#ba-20-re-voting-statuses-and-ballot-cap) (statuses) |
| 0050 | Registration messages are bound to the attempt | [BA-18](#ba-18-registration-and-eligibility) |
| 0051 | The paymaster checks BBSC state; separate allowances for voters and authorities | [BA-13](#ba-13-erc-4337-accounts-and-sponsorship) |
| 0052 | Chain operators and sequencers — permissioned chains are labelled, key holders submit independently, deadlines exceed the forced-inclusion delay | [BA-10](#ba-10-deployment-targets-and-chain-trust) |
| 0053 | Deadlines form one schedule; their values are set by benchmarks | [BA-16](#ba-16-deadline-schedule) |
| 0054 | Core-API reports election readiness; organizers get a pre-flight guide | [BA-17](#ba-17-readiness-report) |
| 0055 | Core publishes client obligations; the identity mapping's retention includes backups | [BA-26](#ba-26-client-obligations-and-portability) (obligations, bundlers), [BA-19](#ba-19-credential-life-cycle) (retention) |
| 0056 | Accepted v1 privacy limits — public weights, network metadata, self-pay linkability | [BA-27](#ba-27-accepted-v1-limitations) |
| 0057 | Verifiers pin the public objects they check; Core-API archives each attempt | [BA-11](#ba-11-data-storage-and-availability) |
| 0058 | Seeded encryption is available for the later Benaloh challenge | [BA-05](#ba-05-ballot-types-and-tally-width) |
| 0059 | The foundations paper, its property names and its notation | [BA-03](#ba-03-paper-properties-and-notation) (properties, notation), [BA-01](#ba-01-decision-records-and-documentation) (the paper's place) |
| 0060 | Properties and limits from the foundations paper | [BA-03](#ba-03-paper-properties-and-notation) |
| 0061 | Authorities approve the election parameters in DKG round 0 | [BA-21](#ba-21-approval-of-the-election-parameters) |
| 0062 | Core-API signs a receipt for every ballot its bundler endpoint takes | [BA-26](#ba-26-client-obligations-and-portability) |
| 0063 | Client portability and conformance — passkey binding, voters' own endpoints, a conformance suite, optional allowed origins | [BA-26](#ba-26-client-obligations-and-portability) |
