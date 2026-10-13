# Handoff 01 — Security and UX Review of the Rayshomar-Core Design

> **Start a session with:** `Read .claude/handoff/01-security-ux-review.md and carry it out.`
>
> **Recommended model / effort:** **Opus 5.5 at `xhigh`**; use `max` if budget allows, or at least for the cryptography and ERC-4337 deep-dives. This is adversarial reasoning across ~45 interlinked documents: protocol-level attacks, trust-model loopholes, conflicts between decisions. Depth matters far more than speed, and the output is analysis, not code. A smaller model at lower effort will find the surface inconsistencies but miss the cross-document attacks, which are the point.
>
> **Written:** 2026-10-11, at the end of the design session that produced the docs. Branch `8-api-redesign`. The docs may still be **uncommitted**: run `git status` first and never commit without asking.

---

## 1. Mission

Perform a **full security, privacy, UX and consistency review of the Rayshomar-Core design documentation**. No real implementation exists yet; `src/` is a legacy prototype. Find:
- **Security / integrity flaws:** ways to break ballot privacy, eligibility, one-ballot-per-credential, recorded-as-cast, counted-as-recorded, or liveness beyond what [docs/security-model.md](../../docs/security-model.md) admits.
- **Privacy leaks:** linkability, metadata, small-election deanonymization.
- **UX problems:** for voters, authorities, verifiers, organizers and auditors.
- **Conflicts** between ADRs, between ADRs and docs, and between docs.
- **Infeasible assumptions:** performance, gas, external dependencies, library capabilities.
- **Unenforced requirements:** a MUST in a protocol doc that no component (contract, Core-API, client) actually enforces.

Out of scope: writing code; reviewing the legacy prototype (except where docs depend on it); editing existing docs **before the user approves a fix**.

## 2. Working agreement with the user (follow strictly)

- The user wants to work **interactively**. Propose, explain briefly, and let them decide. They are not a technical writer, so explain any jargon you introduce.
- For every decision use **AskUserQuestion with 3–4 viable options**, recommended option first and labelled "(Recommended)". Each option says which existing ADRs it **conflicts with or amends**.
- Never present an unconfirmed idea as settled: mark it **Proposed** or ❓.
- **Decisions become new ADRs** (next free number; 0031 was the last at writing). Accepted ADRs are never edited except their status line: `Amended by` / `Refined by` / `Superseded by`. See [docs/adr/README.md](../../docs/adr/README.md).
- After a decision, update the affected docs per the "When you change X, update Y" table in [CLAUDE.md](../../CLAUDE.md), and add new threats to the security model (T21+).
- Don't commit or push without asking.

## 3. Read first (in this order)

1. [CLAUDE.md](../../CLAUDE.md): hard rules, doc conventions, change-propagation table.
2. [docs/overview.md](../../docs/overview.md): system, actors, life cycle (§8), glossary (§12).
3. [docs/security-model.md](../../docs/security-model.md): assets, trust table, S1–S11, T1–T20, limits.
4. [docs/adr/README.md](../../docs/adr/README.md), then the [base architecture](../../docs/adr/Base_Architecture.md) (all sections; at the time of this handoff, ADRs 0001–0031).
5. [docs/protocols/](../../docs/protocols/): ballot-types, eligibility, ballot-submission, key-generation, threshold-decryption, data-formats.
6. [wasm/Design.md](../../wasm/Design.md), [contracts/Design.md](../../contracts/Design.md), [src/Design.md](../../src/Design.md), [db/Design.md](../../db/Design.md).

`graphify` (see CLAUDE.md) indexes code, not these Markdown docs, unless someone ran `/graphify --update`. Read the docs directly.

## 4. Design snapshot (orientation only; the docs are authoritative)

- **Crypto:**
  - Ballots are TFHE `ProvenCompactCiphertextList` with a ZK proof bound to `(chain_id, BBSC, leaf)`, encrypted in browser WASM.
  - Ballot rules are enforced by **homomorphic sanitization** (encrypted validity bit × ballot), never per-ballot decryption ([BA-04](../../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization)).
  - Only the tally is decrypted, by *t*-of-*n* key holders. **Core-API holds one share**, and *t ≥ 2* ([BA-07](../../docs/adr/Base_Architecture.md#ba-07-core-api-key-share)).
  - DKG/decryption are a pluggable interface; development uses `insecure-dev`; the production backend is not chosen ([BA-06](../../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)).
  - Key holders run DKG and decryption **in the browser** (former ADR-0017). Before decryption, **k verifier attestations** of the tally are required on chain, and Core is never a verifier ([BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations)).
  - DSK share backups are passphrase-encrypted ([BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
- **Chain:**
  - EVM L1, L2, permissioned, plus a no-chain DB board ([BA-10](../../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
  - BBSC per attempt. A shared ERC-4337 SAC authenticates by Merkle proof + P-256/WebAuthn/k1 signature ([BA-12](../../docs/adr/Base_Architecture.md#ba-12-signature-schemes)).
  - One PSC per DSC; the DSC is a Safe module with a budgeted Core operator ([BA-14](../../docs/adr/Base_Architecture.md#ba-14-deployer-contract), [BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
  - Core forwards UserOps to NaaS bundlers for now ([BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
  - Ballot data storage is configurable; off-chain data goes to IPFS, uploaded by clients ([BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)).
- **Governance:**
  - The Interface drives transitions through Core-API ([BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).
  - `close()` / `fail()` are operator-only; cancel only before voting ends ([BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).
  - The eligibility root is guarded by publication only ([BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
- **Credentials:**
  - Registration requires a proof of possession, through the Interface or with a one-time token ([BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
  - Carry-over to a new attempt is decided by the Interface; no SSK recovery; identity-mapping retention is configurable ([BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- **Ballots:**
  - Re-voting is configurable ([BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)), and a rejected ballot never costs the vote ([BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
  - The invalid-ballot count is configurable ([BA-04](../../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization)); no IRV/STV and no Benaloh challenge in v1 ([BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).
  - Proofs use `ZkComputeLoad::Verify` ([BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)).

## 5. Leads from the design session

These are **suspicions, not confirmed findings**. Verify each one, discard the false ones with a short reason, and **look beyond this list**.

### 5.1 Security and integrity
1. **Circular verifier trust.** The Interface picks the verifier set and *k* ([BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) and also drives governance ([BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)), while Core coordinates. Interface + Core can appoint colluding verifiers, and T18 returns. `k = 1` is allowed.
2. **Ballot stuffing via absent voters.** The Interface submits registrations and issues registration tokens ([BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)). It could register credentials for eligible voters who never register themselves, and vote with them. Publication only ([BA-18](../../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)) catches this only if the real voter checks.
3. **Self-pinned WASM hashes.** Core writes the module digests to the BBSC at Starting (wasm/Design §8), so a malicious Core can pin a malicious module. Separately, the proprietary Interface page hosts the module, and page JS can exfiltrate choices or SSKs whatever the WASM hash. S9/P4 may promise more than they deliver.
4. **CRS trapdoor and forged proofs.** With `insecure-dev` (and until the CRS ceremony is defined), one party knows the CRS secret. ballot-types §1 relies on the ZK range proof (e.g. `FheBool` entries) so that `Valid()` "only checks sums". A forged out-of-range entry might inflate a tally. Should `Valid()` re-check ranges defensively?
5. **Wrongful rejections.** Core alone posts `verified` / `rejected`. Under `last_counts` a wrongful rejection falls back to an *earlier* (possibly coerced) ballot. Under `single`, Core can delay flags so a voter can't retry before the end ([BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). Do verifiers re-verify proofs or trust the flags? Is a rejection challengeable?
6. **Concentration of power in Core:**
   - coordinator, key holder, operator (sole caller of close/fail), bundler endpoint, verification flags, counted-list builder, tally poster;
   - with *t = 2*, Core + 1 authority can decrypt individual ballots.
   Should a minimum *t* (e.g. 3) or *n − t* margin be enforced?
7. **Sponsored-gas drain.** The PSC deposit is shared across all elections of a DSC ([BA-13](../../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)), and "rejection never costs the vote" allows unlimited retries, bounded only by rate limits. Spam in one election can starve others.
8. **Verification DoS.** `ZkComputeLoad::Verify` makes verification heavier ([BA-09](../../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)). Cheap self-pay spam on L2s can create a backlog that blocks `Stopped → Finishing`.
9. **Partial-decryption binding.** Are partials bound to `tally_hash` and `session_id` so they can't be reused for another ciphertext? Check threshold-decryption.md and the contract functions.
10. **Role confusion in the shared Merkle tree.** Authority and voter leaves share one tree. Check that every path (SAC selectors, `submitBallotDirect`, authority functions) enforces `role`.
11. **Timestamps.** L2 sequencers or permissioned validators can skew `block.timestamp`, which enforces the voting window.
12. **`insecure-dev` guard.** Is anything *preventing* a production election with `backend_id = insecure-dev`, beyond flagging it after the fact?
13. **No-chain equivocation.** Core signs the board and could show different logs to different parties; anchoring is only Proposed.
14. **Weight and overflow trust.** Weights come from the Interface and go into leaves; the tally width *W* is computed from them. A wrong *W* means silent overflow.
15. **Carry-over and PoP replay.** The registration message has no attempt ID, which is intended for carry-over. Check whether a reset ([BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)) can be bypassed by replaying an old PoP.

### 5.2 Privacy
1. **Public re-voting.** Re-votes are visible per credential on chain, so a coercer who knows the voter's credential sees them. This weakens the coercion rationale of [BA-20](../../docs/adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).
2. **Self-pay linkability.** EOAs link to wallet history and funding sources.
3. **Public weights.** Weights in the published leaf list reveal, for example, shareholder holdings.
4. **Small elections.** Aggregates, the invalid count, turnout and timing can deanonymize voters in tiny elections. Is a minimum electorate size needed?
5. **Interface retention.** [BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle) covers only Core; the Interface keeps its own identity mapping.
6. **Network metadata.** NaaS bundlers, RPC providers and IPFS pinning services see IP addresses next to credentials.

### 5.3 UX
1. **No grace for late registration.** Exclusion is automatic, and a lost device after Starting means no aided vote ([BA-19](../../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)). The voter can't switch to self-pay after the freeze.
2. **Browser DKG.** Authorities must stay present for multi-round browser DKG with deadlines (tab open, mobile?). Add passphrase backup handling ([BA-08](../../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)).
3. **Proof time on low-end phones,** and the thread-pool hosting requirements on the Interface (COOP/COEP or a root `coordinator.js`).
4. **Silent zeroing** of invalid ballots puts the burden on exact client-side validation.
5. **Pending verification under `single`** blocks a retry; feedback latency is unclear.
6. **Self-pay** needs a funded wallet on a specific L2.
7. **IPFS client uploads** ([BA-11](../../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) need upload or pinning credentials. If Core provides them, Core can censor, which contradicts the ADR's rationale.
8. **Inclusion check "directly from chain".** It needs an RPC endpoint in the browser. If Core or the Interface provides it, they can lie.
9. **Results delay** from the attestation and decryption windows, and verifier availability.
10. **Organizer friction:** a Safe budget approval per election ([BA-14](../../docs/adr/Base_Architecture.md#ba-14-deployer-contract)), an unknown fee formula, and confusion over re-registration on a new attempt.

### 5.4 Consistency
1. **Starting → Ready "retry" after the BBSC is deployed.** [BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) says one BBSC per attempt, but participants and configuration can change in Ready, which changes the root and the config frozen into the deployed BBSC. Does a retry redeploy? Then the attempt has two BBSCs. Likely a real contradiction.
2. **Transition wording ([BA-15](../../docs/adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).** "The Interface requests every transition" vs automatic deadlines and attestation gating ([BA-22](../../docs/adr/Base_Architecture.md#ba-22-tally-attestations)). Check overview §8, src §5 and contracts §2.2 agree.
3. **Security-model statuses** after the decisions then recorded as ADRs 0016–0031 (S1/S7/S9/S11, T-rows).
4. **The DB schema** covers every field the protocols need (e.g. verifier submission path ❓, `dkg_session` retry semantics, `registrations_reset` for attempt 1).
5. **Glossary gaps:** Safe, module, verifier set, *k*, attestation deadline.

### 5.5 Feasibility
1. Browser threshold key generation, including a large EvK (former ADR-0017).
2. EvK size: IPFS distribution, Core memory, every verifier downloading it.
3. Sanitization cost (PBS) × ballots for Core, and *again* for every verifier before attesting.
4. WebAuthn/P-256 Solidity fallback gas inside `validateUserOp` under ERC-7562 validation limits.
5. Zama Threshold KMS license and whether it can run as a browser client.
6. Pinning permanence vs P6 (verifiable forever).
7. Seeded encryption in TFHE-rs for a later Benaloh challenge ([BA-05](../../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).

## 6. Method

1. **Trust map:** actors × assets × "trusted for / not trusted for" (security model §2). Note every place a doc silently assumes more trust than the table states.
2. **Life-cycle walk:** for each state and step in overview §8, ask who can deviate, what breaks, whether it's detectable, by whom, and when (before or after harm).
3. **ADR conflict matrix:** cross-check related ADRs pairwise (governance 0014/0018/0022/0023; credentials 0010/0020/0021/0030; keys 0005/0006/0016–0019; ballots 0004/0007/0012/0024/0025/0031; infrastructure 0008/0009/0026/0027).
4. **MUST audit:** list every MUST/SHOULD in `docs/protocols/` and the security model, and name the component that enforces it. Unenforced or unenforceable ones are findings.
5. **Persona walkthroughs:** aided voter on a low-end phone with a passkey; self-pay voter; authority in the browser; verifier; organizer using the Interface; external auditor.
6. **External facts:** verify capabilities you rely on with WebSearch (TFHE-rs WASM/zk-pok, ERC-4337/ERC-7562 rules, RIP-7212/EIP-7951, Safe modules, IPFS pinning) and cite sources.

## 7. Output

1. **Report file.** Default: `docs/reviews/<YYYY-MM-DD>-security-ux-review.md`. First ask the user whether it should stay internal instead, e.g. `.claude/reviews/`. Contents:
   - summary table sorted by severity;
   - one section per finding;
   - a "checked and fine" list, so the next reviewer knows what was covered.
2. **Finding format:**

   | Field | Content |
   |---|---|
   | ID | `SEC-nn`, `PRIV-nn`, `UX-nn`, `CONS-nn`, `FEAS-nn` |
   | Severity | Critical / High / Medium / Low / Info (rubric below) |
   | Confidence | Confirmed / Likely / Speculative |
   | Affected | Docs, sections and ADRs |
   | Scenario | Concrete: who does what, and what breaks |
   | Why current mitigations miss it | |
   | Options | 3–4 viable fixes, recommendation first, each with the ADRs it conflicts with or amends |
   | Fix effort | Doc-only / contract / Core / client / research |

   **Severity rubric:**
   - **Critical:** silently breaks ballot privacy or result integrity for a whole election, within the stated trust model.
   - **High:** breaks a stated property for some voters, needs only one party already partly trusted, or makes elections fail commonly.
   - **Medium:** a weaker or conditional property break, or a significant UX failure.
   - **Low:** a hardening opportunity or minor UX issue.
   - **Info:** a documentation gap.
3. **Interactive resolution.** Walk the user through Critical and High findings first, with AskUserQuestion (at most 4 per round, 3–4 options each).
   - Record each accepted fix as a new ADR, and update status lines on the ADRs it amends or refines.
   - Update the affected docs, security model, glossary and `CLAUDE.md` hard rules.
   - Leave unresolved items as ❓ with a reference to the finding ID.

## 8. Verification after editing docs

The previous session's helper scripts lived in a temporary scratchpad and are gone. Recreate them in your own scratchpad:
- **Link checker:** a Python script that resolves every relative `](...)` target and anchor. Use GitLab's slug rules: lowercase; drop punctuation and emoji; spaces → `-`; **collapse runs of hyphens** (GitHub doesn't collapse them, so avoid `&` and `—` in headings you link to).
- **Mermaid render check:**
  - `PUPPETEER_SKIP_DOWNLOAD=1 npm install @mermaid-js/mermaid-cli@11.4.2` in the scratchpad;
  - a puppeteer config `{"executablePath":"/usr/bin/google-chrome-stable","args":["--no-sandbox","--headless=new"]}`;
  - extract each ```` ```mermaid ```` block and render it with `mmdc`.
  - Known gotchas: `;` inside sequence-diagram messages breaks parsing; declare all participants at the top; keep state-diagram labels short.
- The shell is **zsh**: unquoted `$VARS` don't word-split, and unmatched globs are errors.
- Run `graphify update .` at the end (CLAUDE.md rule).
