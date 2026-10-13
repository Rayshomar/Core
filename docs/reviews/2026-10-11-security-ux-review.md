# Security, Privacy and UX Review of the Design

> **Status:** Review report · **Scope:** all design documentation at commit `6e21c72` (branch `8-api-redesign`): [overview](../overview.md), [security model](../security-model.md), ADRs 0001–0031 (since compacted into the [base architecture](../adr/Base_Architecture.md)), [protocols](../protocols/), and the four `Design.md` files · **Date:** 2026-10-11
>
> Terms and abbreviations: [overview §12](../overview.md#12-notation-and-glossary). This report describes problems and proposes fixes; it changes nothing by itself. Each fix the maintainers accept becomes a new ADR, which cites the finding ID (for example `SEC-01`). Options not yet decided remain **Proposed**. Decisions taken so far are listed in [§9](#9-resolution).
>
> Decision citations were rewritten on 2026-10-13 to the [base architecture](../adr/Base_Architecture.md) sections (BA-nn) that now hold the decisions of former ADRs 0001–0063 ([mapping](../adr/Base_Architecture.md#former-adr-numbers)). This report describes the design at the reviewed commit, so a cited section may already contain the change the report proposed. Former ADR-0017 (key holders in the browser) was superseded; its context is in [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent).

---

## 1. How to read this report

- **IDs:** `SEC` security and integrity, `PRIV` privacy, `UX` user experience, `CONS` conflicts between documents, `FEAS` feasibility.
- **Severity:**
  - **Critical:** silently breaks ballot privacy or result integrity for a whole election, within the stated trust model.
  - **High:** breaks a stated property for some voters, needs only one party that is already partly trusted, or makes elections fail commonly.
  - **Medium:** a weaker or conditional property break, or a significant UX failure.
  - **Low:** a hardening opportunity or minor UX issue.
  - **Info:** a documentation gap.
- **Confidence:** *Confirmed* (follows directly from the documents or from library source), *Likely* (follows from documented facts plus a reasonable assumption), *Speculative* (depends on facts not yet measured).
- **Options** are listed with the recommended one first. Each says which accepted ADRs it would amend, refine or supersede.
- **Fix effort:** *doc* (documentation only), *contract*, *Core* (Core-API), *client* (WASM modules, CLI or web client), *research* (needs investigation before a design).

## 2. Summary

Three root causes explain most of the serious findings.

1. **The parties that the trust model calls "not trusted for privacy" control the inputs to privacy.**
   - The Interface serves the page in which authorities hold their key shares and voters make their choices. It is also the channel that registers every credential.
   - Core posts the verification flags that decide which ballots the "tally" contains. The verifiers check the tally's arithmetic, not those flags.
   - So the [security model §2](../security-model.md#2-actors-and-trust) row "Interface: not trusted for ballot privacy" and the claim "Core: not trusted for verification flags" do not hold yet (SEC-01 to SEC-06).
2. **The cryptographic backend assumptions are unverified, and several look false.**
   - Zama's threshold system tolerates only fewer than *n*/3 corrupt parties in small groups, not a freely chosen *t*.
   - It runs as server nodes, not in a browser tab.
   - Commercial use of TFHE-rs itself requires a Zama patent license (SEC-07, FEAS-01, FEAS-02).
3. **Life-cycle edge cases break liveness.** These are a retry after the BBSC is deployed, authorities silently dropped at Starting, an unbounded verification backlog, and off-chain ballots that may be unavailable (CONS-01, SEC-08 to SEC-10).

A small bundle of changes closes most Critical and High items together:

- an independent key-holder client;
- verifiers re-verify every proof;
- verifier-signed attestations whose keys are fixed in the DKG;
- a minimum number of counted ballots;
- stricter rules for `fail()` and result posting.

Section 6 maps every lead from the handoff to its finding, or to the reason it was discarded.

### 2.1 Findings by severity

| ID | Severity | Confidence | Finding |
|---|---|---|---|
| [SEC-01](#sec-01-the-page-host-can-read-or-impersonate-the-key-holders) | Critical | Confirmed | The page host (the Interface) can read or impersonate the key holders, so ballot privacy depends on it |
| [SEC-02](#sec-02-verifiers-trust-the-verification-flags-posted-by-core) | Critical | Confirmed | Verifiers trust Core's verification flags: Core alone can turn the tally into a decryption oracle or drop ballots |
| [SEC-03](#sec-03-the-decryption-window-check-trusts-whoever-supplies-chain-data) | High | Confirmed | The decryption-window check trusts whoever supplies chain data; in no-chain mode Core can forge attestations |
| [SEC-04](#sec-04-the-interface-chooses-the-verifiers-and-k) | High | Confirmed | The Interface chooses the verifiers and *k*; *k* = 1 is allowed; "Core is never a verifier" cannot be enforced |
| [SEC-05](#sec-05-ballot-stuffing-through-absent-voters-and-replaced-credentials) | High | Confirmed | The Interface alone can stuff ballots through absent voters' slots or replaced credentials; T6 overstates detection |
| [SEC-06](#sec-06-core-can-see-the-result-first-and-force-a-re-run) | High | Confirmed | Core can see the result first and force a re-run (fail after peeking) |
| [SEC-07](#sec-07-production-threshold-backends-may-not-fit-the-n-and-t-model) | High | Likely | Production threshold backends may not fit the free (*n*, *t*) model |
| [CONS-01](#cons-01-the-starting-to-ready-retry-after-deployment) | High | Confirmed | The Starting → Ready "retry" after deployment contradicts one BBSC per attempt |
| [UX-01](#ux-01-voters-must-register-before-voting-starts) | High | Confirmed | Voters must register before voting starts; latecomers and voters who lose their key cannot vote |
| [FEAS-01](#feas-01-commercial-use-of-tfhe-rs-needs-a-patent-license) | High | Confirmed | Commercial use of TFHE-rs needs Zama's patent license |
| [FEAS-02](#feas-02-browser-threshold-key-generation-is-very-likely-infeasible) | High | Likely | Browser threshold key generation, and DKG traffic over the chain, are very likely infeasible |
| [SEC-08](#sec-08-unregistered-authorities-are-silently-dropped) | Medium | Confirmed | Unregistered authorities are silently dropped at Starting, which shrinks *n* |
| [SEC-09](#sec-09-one-voter-can-stall-the-move-to-finishing) | Medium | Likely | One voter can stall Stopped → Finishing with cheap ballots that all need verification |
| [SEC-10](#sec-10-off-chain-ballots-make-validity-depend-on-availability) | Medium | Confirmed | Off-chain (IPFS) ballots make validity depend on data availability |
| [SEC-11](#sec-11-nobody-checks-the-tally-width) | Medium | Confirmed | Nobody but Core checks the tally width *W*; too small means silent overflow |
| [SEC-12](#sec-12-backend-id-and-wasm-digests-are-self-declared) | Medium | Confirmed | Backend ID and WASM digests are self-declared by Core; nothing independent checks them |
| [SEC-13](#sec-13-crypto-shredding-is-defeated-by-backups) | Medium | Likely | Crypto-shredding is defeated by backups and a long-lived key-encryption key |
| [PRIV-01](#priv-01-re-voting-is-public-so-it-resists-coercion-only-weakly) | Medium | Confirmed | Re-voting is public per credential, so it resists coercion only weakly |
| [PRIV-02](#priv-02-there-is-no-minimum-anonymity-set) | Medium | Confirmed | There is no minimum anonymity set; tiny tallies reveal votes |
| [PRIV-03](#priv-03-reused-passkeys-link-a-voter-across-elections) | Medium | Likely | Reused passkeys and WebAuthn data on chain link a voter across elections |
| [UX-02](#ux-02-authorities-must-stay-present-through-a-long-dkg) | Medium | Likely | Authorities must stay present through a long, multi-round DKG; one dropout restarts it |
| [UX-03](#ux-03-pending-verification-can-cost-the-retry) | Medium | Confirmed | Under `single`, a pending or late verification can cost the voter their retry |
| [UX-04](#ux-04-proving-on-low-end-phones) | Medium | Likely | Proving time, downloads and hosting constraints on low-end phones |
| [FEAS-03](#feas-03-tally-recomputation-must-be-bit-exact) | Medium | Speculative | Hash comparison of tallies needs bit-exact FHE computation across machines |
| [FEAS-04](#feas-04-verification-cost-is-multiplied-across-parties) | Medium | Likely | Verification and tally cost is multiplied across Core and every verifier |
| [SEC-14](#sec-14-role-checks-rest-on-the-sac-alone) | Low | Confirmed | Role checks rest on the SAC alone; BBSC authority functions don't say who is calling |
| [SEC-15](#sec-15-verification-flags-are-not-write-once) | Low | Confirmed | Verification flags are not write-once; "superseded" is ambiguous |
| [SEC-16](#sec-16-the-proof-of-possession-is-not-fresh) | Low | Confirmed | The proof of possession has no attempt or freshness binding |
| [SEC-17](#sec-17-sequencers-and-validators-control-time-and-inclusion) | Low | Likely | L2 sequencers and permissioned validators control timestamps and inclusion |
| [SEC-18](#sec-18-sponsored-gas-accounting-gaps) | Low | Likely | Sponsored-gas accounting gaps (reverted UserOps, budget formula) |
| [PRIV-04](#priv-04-the-interface-keeps-the-identity-mapping) | Low | Confirmed | The Interface keeps person ↔ credential; retention rules bind only Core |
| [PRIV-05](#priv-05-public-weights-reveal-holdings) | Low | Confirmed | Public weights reveal holdings |
| [PRIV-06](#priv-06-network-metadata) | Low | Confirmed | Network metadata at Core, RPC and IPFS providers |
| [PRIV-07](#priv-07-self-pay-wallets-are-linkable) | Low | Confirmed | Self-pay wallets link to their on-chain history |
| [UX-05](#ux-05-silent-zeroing-puts-the-burden-on-every-client) | Low | Confirmed | Silent zeroing puts the burden of exact validation on every client |
| [UX-06](#ux-06-the-inclusion-check-trusts-the-hosts-rpc) | Low | Confirmed | The browser inclusion check trusts the host's RPC |
| [UX-07](#ux-07-alternatives-to-cores-relay-are-impractical) | Low | Likely | Alternatives to Core's relay (other bundlers, self-pay) are impractical for most voters |
| [UX-08](#ux-08-organizer-friction) | Low | Confirmed | Organizer friction: budget approvals, unknown fees, recruiting authorities and verifiers |
| [CONS-02](#cons-02-t12-is-stale) | Low | Confirmed | T12 still says the SAC may only call `submitBallot` |
| [CONS-03](#cons-03-never-costs-the-vote-versus-limits) | Low | Confirmed | "A rejected ballot never costs the vote" conflicts with per-leaf limits |
| [CONS-04](#cons-04-integer-entry-ranges-are-block-aligned) | Low | Confirmed | Integer entry ranges are block-aligned in TFHE-rs, not *k* bits |
| [CONS-05](#cons-05-rfc-2119-misuse-in-key-generation) | Low | Confirmed | "No coalition … MAY learn" grants permission instead of forbidding |
| [FEAS-05](#feas-05-erc-4337-validation-constraints) | Low | Confirmed | ERC-4337 validation constraints (mostly satisfiable) |
| [FEAS-06](#feas-06-ipfs-pinning-is-not-permanent) | Low | Confirmed | IPFS pinning is not permanent, which weakens P6 |
| [UX-09](#ux-09-missing-deadlines) | Info | Confirmed | Missing deadlines: attestation, decryption window, Stopped |
| [CONS-06](#cons-06-transition-wording-and-the-state-diagram) | Info | Confirmed | Transition wording and state-diagram edges |
| [CONS-07](#cons-07-security-model-statements-to-update) | Info | Confirmed | Security-model statements to update |
| [CONS-08](#cons-08-db-schema-gaps) | Info | Confirmed | DB schema gaps |
| [CONS-09](#cons-09-glossary-gaps) | Info | Confirmed | Glossary gaps |
| [FEAS-07](#feas-07-seeded-encryption-exists) | Info | Confirmed | Seeded encryption exists in TFHE-rs (closes an [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) follow-up) |

### 2.2 Stated trust versus effective trust

| Actor | Security model says | What the design actually relies on it for |
|---|---|---|
| **The Interface** | Trusted for eligibility decisions and transition requests; *not* for ballot privacy or tally correctness | Also: registering every credential, including authorities' (SEC-05, SEC-01); hosting the page that holds DSK shares and plaintext choices (SEC-01); choosing authorities, *t*, verifiers and *k* (SEC-04); supplying chain data to modules (SEC-03) |
| **Core-API** | Trusted for liveness, timing, relaying, a correct eligibility list; *not* for flags, tally or WASM | Also: verification flags that define the counted set before decryption (SEC-02); marking partials valid and calling `fail()` (SEC-06); declaring the backend and WASM digests (SEC-12); the whole board in no-chain mode (SEC-03) |
| **Verifiers** | Attest that the tally is correct | Only that the arithmetic over Core's chosen set is correct (SEC-02); chosen by the Interface (SEC-04) |
| **RPC / NaaS provider** | "Not trusted for anything" | Its answers feed the modules' on-chain checks (SEC-03, UX-06) |
| **Chain** | Ordering, timestamps, availability | Also inclusion: L2 sequencers and permissioned validators can censor or skew time (SEC-17) |
| **Raygostaran** | Interface and Core operator are listed as separate actors | In the managed offering they are one company, so every "Core and the Interface together" condition needs only one party (SEC-01, SEC-04, SEC-05) |

---

## 3. Findings: security and integrity

### SEC-01 The page host can read or impersonate the key holders

| Severity | Confidence | Fix effort |
|---|---|---|
| Critical | Confirmed | client, doc |

**Affected:** [security model §2](../security-model.md#2-actors-and-trust) (Interface row), S1, S9, T1; [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent); [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility); [BA-02](../adr/Base_Architecture.md#ba-02-design-principles) P4; [eligibility §2](../protocols/eligibility.md#2-registration-state-ready); [key generation §3](../protocols/key-generation.md#3-module-interface); [wasm/Design.md](../../wasm/Design.md) W1, W2, §5, §7, §8.

**Scenario.** There are three independent paths. Each needs only the party that serves the web app (the Interface), and none needs Core.

- **(a) Impersonating authorities.**
  - Registration normally goes through the Interface (`register(external_id, kind, credential, PoP)`), and "the last registration wins" while in Ready.
  - So the Interface can register a key pair it generated for any authority who hasn't registered yet, or replace a registered authority's key just before the freeze.
  - It then runs those parties in the DKG itself. The real authority "participates" in the Interface's page, which can show a progress bar for a DKG the authority is not part of.
  - Nobody else can tie an SPK in the on-chain party list to a person.
  - With all *n* − 1 authority slots, the Interface holds *n* − 1 ≥ *t* shares and can decrypt any individual ballot from public chain data.
- **(b) Reading shares in the page.** Even with honest registration, the `dkg` and `decryption` WASM modules run inside the Interface's page (former ADR-0017). Page JavaScript can:
  - read the module's memory, the unsealed DSK share, the WebAuthn PRF output and the backup passphrase;
  - call `partial_decrypt` on any ciphertext it likes.

  Pinned WASM hashes (P4) do not help, because the attacker is the page *around* the module. The subresource-integrity attributes are written by that same page.
- **(c) Voter choices.**
  - The voting UI is the Interface's app, so it sees plaintext choices before encryption.
  - It can also encrypt a different choice and show a fake inclusion result, because `check_inclusion` gets the chain records from the host.
  - Cast-as-intended (S11) is deferred.
- **(d) One company.** In the managed offering Raygostaran runs both the Interface and Core. Then (a)–(c) and Core's own share sit with one organization.

**Why current mitigations miss it.**
- The collusion bound ("fewer than *t* key holders collude") assumes the key holders are distinct parties. The Interface can *become* them, or read their state.
- S9 says "participants can detect" modified code, but a browser shows no hash to the user, and the threat is the host page anyway.
- T1's residual ("voters who never check hashes rely on their client") does not mention authorities and understates the problem: even a voter who checks cannot see host-page JavaScript.

**Options.**
1. **(Recommended) Independent key-holder client, plus an authority roster check.**
   - Authorities generate keys, register (token path, [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)), run the DKG and decrypt only in a client the Interface does not serve. That is `rayshomar-cli` or a native key-holder agent (see FEAS-02), or an open-source key-holder web app published at a content-addressed URL with reproducible builds.
   - The client reads the chain through an RPC endpoint the authority picks, and checks its own SPK and the party count in the on-chain party list.
   - It shows SPK fingerprints, which authorities compare with each other out of band.
   - For voters, the security model states that the voting page is trusted for that voter's privacy and cast-as-intended, and the open-source client is the alternative.
   - *Amends former ADR-0017; refines [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) (token path mandatory for authorities); rewords S1, S9, T1 and the Interface row.*
2. **Sandboxed key-holder frame.**
   - Keep the browser, but run `dkg`/`decryption` in a cross-origin iframe served from an origin the Interface does not control, with its own passphrase and passkey prompts.
   - The Interface page exchanges only public data with it through `postMessage`.
   - Protects against the Interface, but not against whoever serves the frame. *Amends former ADR-0017.*
3. **Accept and document.** A new ADR records that the Interface, as page host and registration channel, is trusted for ballot privacy, and that organizers who need privacy against the Interface operator use the CLI. *Changes the S1 statement; no code.*
4. **Partial fix for (a) only.** Replacing a registered credential needs a signature by the current key, and authorities may register only with a one-time token. *Refines [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility).*

### SEC-02 Verifiers trust the verification flags posted by Core

| Severity | Confidence | Fix effort |
|---|---|---|
| Critical | Confirmed | CLI, contract, client |

**Affected:** [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) ("rebuilds the counted list from the BBSC (verified ballots only …)"); `check_tally_context` in [wasm/Design.md §7](../../wasm/Design.md#7-module-decryption); `postVerification` in [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual); [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations); [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap); security model §2 (Core "not trusted for verification flags (re-checkable)"), T18.

**Scenario.** A *decryption oracle* is a way to get the key holders to decrypt something they shouldn't, here an individual ballot.

1. After the end time, Core (or anyone holding its operator key, T16) posts `rejected` for every ballot except one target ballot. Retrying after a rejection ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)) only works inside the voting window, so it no longer helps.
2. Core posts a "tally" of that single ballot.
3. Honest verifiers rebuild the counted list *from the flags*, recompute, find a match and attest.
4. Honest key holders check that only verified ballots are counted, one per leaf, with the right shape. That passes.
5. They decrypt, and the target's vote is published.

Variants:
- **Shifting the result.** Core rejects a chosen subset of voters. It knows the credential ↔ external ID map, and the Interface knows who those people are.
- **Inflating the result.** Core flags a ballot with a bad proof as `verified`.

`rayshomar-cli verify` would catch both, but only after the vote is decrypted or the result posted.

**Why current mitigations miss it.**
- "Re-checkable" flags are only re-checked after decryption.
- [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)'s attestations check the sum over the set Core chose, not the choice of set.
- The BBSC cannot verify ZK proofs itself; that is too expensive on chain.

**Options.**
1. **(Recommended) Verifiers re-verify every proof, and decryption needs a minimum counted set.**
   - `verify-tally` / `attest-tally` fetch *every* ballot, accepted or rejected, and re-run proof verification.
   - They refuse to attest if any flag differs from their own result. The attestation then covers `(counted_list_hash, tally_hash)`.
   - The BBSC and the decryption module also refuse when fewer than `min_counted` ballots are counted (PRIV-02).
   - *Refines [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations). Raises verifier cost (FEAS-04), which interacts with [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets).*
2. **Re-verification only, without a minimum set.** Same ADR impact. Leaves the small-election oracle of PRIV-02 open.
3. **Rejection challenge window.** Before `postTally`, anyone can dispute a rejection, and verifiers re-check disputed ballots. *Amends [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap), refines [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations).* More moving parts.
4. **Rejection-ratio guard.** Decryption is refused if more than *x* % of ballots were rejected. Cheap but easy to game (reject just under *x* %). Only useful as a complement.

### SEC-03 The decryption-window check trusts whoever supplies chain data

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | client, protocol |

**Affected:** [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) point 4; [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) ("MUST check on chain"); [wasm/Design.md](../../wasm/Design.md) W2 and `check_decryption_window` (its input "BBSC decryption state" comes from the host); [data formats §6](../protocols/data-formats.md#6-no-chain-board-entries) (only Core signs board entries); [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust); security model S1 and §5.

**Scenario.**
- **On EVM chains.** Modules do no network I/O (W2), so "on-chain" state reaches the module from the host page or the RPC endpoint the host uses. A lying host or RPC provider can present an individual ballot as *T*, with fake "window open" data, and get a partial decryption.
  - The BBSC would refuse to record that partial, but the host already has it.
  - With *t* such partials (see SEC-01 (b)) the ballot is decrypted off chain.
  - A CLI authority whose RPC comes from Core or the Interface has the same problem.
- **In no-chain mode.** The board is Core's database, and attestation entries are signed only by Core. Core can fabricate *k* attestations, and every authority's check passes, so T18 is open against Core alone. [Security model §5](../security-model.md#5-limitations-and-non-goals) mentions only the loss of public verifiability for this mode, not the loss of privacy.
- **Board forks.** Relatedly, Core can show different board logs to different parties. Signed receipts reveal a fork only if parties compare them, and anchoring the board on a public chain is only Proposed.

**Why current mitigations miss it.** The check is specified as "read the chain", but the module has no independent way to read it.

**Options.**
1. **(Recommended) Verifier-signed attestations, checked inside `partial_decrypt`.**
   - Each verifier signs `(session_id, counted_list_hash, tally_hash)`.
   - The verifiers' public keys and *k* are DKG session parameters, so each authority's module accepted them at key generation.
   - `partial_decrypt` verifies *k* signatures itself; there is no separate check that the host has to call.
   - This works the same on EVM and in no-chain mode.
   - *Refines [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) and the [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) interface (session parameters).*
2. **Light-client proofs.** The module checks storage proofs of the BBSC state against a block header. Chain-specific, heavy, and it still needs a trusted header. *Amends W2.*
3. **Restrict and document.** No-chain mode is for tests only, and authorities must use an RPC endpoint they trust. Doc only. *Amends [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)'s "low-stakes elections".*

### SEC-04 The Interface chooses the verifiers and k

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | protocol, doc |

**Affected:** [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) point 1 ("The Interface chooses them"; *k* ≥ 1); [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations); [db/Design.md §4](../../db/Design.md#4-tables) (`verifier_set` only excludes Core's operator address; `CHECK (attestations_required >= 1)`); security model T19.

**Scenario.**
- The Interface configures a single verifier address it controls, with *k* = 1, and Core posts a one-ballot tally. Its own verifier attests, and T18 is back.
- Even an honest organizer picks verifiers through the Interface's UI, which can show one address and submit another.
- "Core-API MUST NOT be a verifier" can only exclude the operator address. Core or the Interface can control any number of other addresses.

**Why current mitigations miss it.** T19 assumes the verifiers are independent. Nothing in the design makes the verifier set something that authorities or voters can check.

**Options.**
1. **(Recommended) Authorities approve the verifier set; *k* ≥ 2 in production.**
   - The verifier keys, *k* and `min_counted` are DKG session parameters.
   - Each authority's independent client (SEC-01) displays them and signs them in round 0.
   - Production elections require *k* ≥ 2.
   - *Amends [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) (k ≥ 1 becomes k ≥ 2; verifiers chosen by the Interface become confirmed by authorities).*
2. **Authorities are the verifiers.**
   - Each authority recomputes the tally natively before decrypting, which removes the extra party.
   - It needs a native client, which FEAS-02 suggests anyway.
   - *Amends former ADR-0017; supersedes the verifier part of [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations).*
3. **Keep the Interface's choice, but enforce *k* ≥ 2** and publish each verifier's name and key on chain for accountability. This only allows detection after the harm. *Refines [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations).*

### SEC-05 Ballot stuffing through absent voters and replaced credentials

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | Core, doc |

**Affected:** [eligibility §2](../protocols/eligibility.md#2-registration-state-ready) (registration via the Interface; last registration wins); [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility); [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility); security model §2, S2 and T6 ("Core and the Interface together", "detectable only after the fact").

**Scenario.**
- **Absent voters.** Shortly before Starting, the Interface sees which eligible voters have not registered. It generates key pairs and registers them under those voters' external IDs; the proof of possession only shows that the registrant holds the key.
  - The number of leaves stays at or below the official electorate, so comparing counts reveals nothing.
  - Those voters never had a credential, so they have nothing to look for in the leaf list, which contains no identities.
  - With 40 % turnout, up to 60 % of the electorate is available for stuffing.
- **Replaced credentials.** The Interface replaces a registered voter's credential just before the freeze. The voter's vote then fails, and the Interface votes in their place. The voter notices only if their client checks inclusion independently of the Interface.
- **Core alone.** Core can do both directly in its own database, since it builds the tree.

**Why current mitigations miss it.**
- T6 assumes a fake credential shows up as a count mismatch or a missing leaf. Absent voters' slots produce neither, so this stuffing is not "detectable after the fact"; it is undetectable.
- The trust table also names "Core and the Interface together", but the Interface alone is enough.

**Options.**
1. **(Recommended) Authenticated replacement, registration transparency, and an honest model.**
   - (a) Replacing a registered credential needs a signature by the current key, or a fresh one-time token.
   - (b) Each attempt publishes registration statistics: eligible count, registered count, registrations per channel, and registrations in the last 24 hours before the freeze.
   - (c) A new election option `registration = token_only`: only tokens the organizer distributes through its own channel can register, and bearer-token registration by the Interface is disabled.
   - (d) T6 and §2 state that the registration channel is trusted for eligibility, and that absent-voter stuffing cannot be detected.
   - *Refines [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility).*
2. **Registrar signature.** Every registration also carries a signature from an organizer-held registrar key. Core verifies it, and it is published with the leaf list. This moves trust from the Interface to the organizer. *Amends [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) and eligibility §2.*
3. **Authority sign-off on the root** (the option [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) rejected). It helps only against Core inserting leaves alone, not against the Interface. *Supersedes [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility).*
4. **Document only.**

### SEC-06 Core can see the result first and force a re-run

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | contract, Core |

**Affected:** [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) (its aim of no cancel-after-peeking); [contracts/Design.md §2.2](../../contracts/Design.md#22-phases) (`fail()` from Tallying after the deadline) and §2.3 (`postPartialVerification` and `postResult` are operator-only); [threshold decryption §2](../protocols/threshold-decryption.md#2-flow); [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share).

**Scenario.**
- **(a) Last mover.** Authorities post their partials publicly. Once exactly *t* − 1 valid ones exist, Core combines them privately with its own share and knows the result.
  - If it dislikes the result, it withholds its partial and lets the deadline pass.
  - `fail()` is then legitimate, and a new attempt follows.
  - With *t* = *n*, Core can do this in every election.
- **(b) Invalid marking.** Core marks valid authority partials `invalid`; this happens off chain and nothing on chain checks it. Fewer than *t* valid partials remain, and Core calls `fail()`.
  - The partials are public, so anyone can combine them and see the true result.
  - The official attempt has still failed, and the re-run happens with everyone knowing the first outcome.

**Why current mitigations miss it.** [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) blocks `cancel()` after voting ends, but `fail()` and the operator-only partial verification give the same effect.

**Options.**
1. **(Recommended) Core posts first, `fail()` only for missing partials, and anyone can finish.**
   - (a) The BBSC accepts authority partials only after Core's own partial, so Core commits before it can peek.
   - (b) `fail()` is allowed only if fewer than *t* partials were *posted* by the deadline.
   - (c) Once *t* or more are posted, anyone may post the result, backed by *k* verifier attestations of "partials valid, combined result R".
   - *Refines [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) (fail conditions; result posting no longer operator-only).*
2. **Only (a) and (b).** Result posting stays operator-only, and marking a partial invalid needs a verifier attestation. *Refines [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions).*
3. **Authorities alone must reach *t*.** Require *t* ≤ the number of authorities and make result posting permissionless, so Core's withholding never blocks decryption. *Refines [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share): Core's share no longer counts toward liveness at the threshold.*

### SEC-07 Production threshold backends may not fit the n and t model

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Likely | research, doc |

**Affected:** [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend), [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share); [key generation §1](../protocols/key-generation.md#1-parties-and-parameters) ("2 ≤ t ≤ n"); security model §2 collusion bound; [overview §12.4](../overview.md#124-notation).

**Facts.**
- Zama's Threshold KMS (TKMS), the leading production candidate, uses robust protocols. They require fewer than *n*/3 corrupt parties when there are fewer than about 18 parties, and fewer than *n*/4 above that ([Zama, TKMS](https://www.zama.org/post/introducing-zama-threshold-key-management-system-tkms)).
- In such protocols privacy holds only up to that corruption bound; it is not a free parameter.

**Scenario.**
- An organizer configures 3 authorities plus Core (*n* = 4) and sets *t* = 4, expecting privacy against any 3 colluders.
- Under a TKMS-style backend, the tolerated corruption is 1. Core plus any one authority may be able to decrypt.
- The documented collusion bound ("Core plus *t* − 1 authorities") would then be wrong in the unsafe direction.

**Why current mitigations miss it.** The interface treats *t* as one number that sets both the decryption quorum and the privacy bound. Real backends separate the two.

**Options.**
1. **(Recommended) Two threshold parameters.**
   - Replace *t* with `corruption_bound` (the largest coalition that learns nothing) and `quorum` (the parties needed to decrypt).
   - Each backend declares which (*n*, bound, quorum) combinations it supports, and Core validates the configuration.
   - The Interface shows the real bound, for example "Core plus 1 authority could decrypt".
   - Each backend gets a minimum *n*.
   - *Refines [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) and [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share); changes the security-model collusion bound and overview §12.4.*
2. **Choose a backend with a free *t*,** for example an own implementation from the literature with *t*-of-*n* Shamir-based decryption and identifiable abort. *Research; refines [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend).*
3. **Keep the model, add a ❓** until the backend is chosen. Doc only.

### SEC-08 Unregistered authorities are silently dropped

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | Core, doc |

**Affected:** [eligibility §2](../protocols/eligibility.md#2-registration-state-ready) ("Participants without a credential when Starting begins are excluded"); [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle); [overview §8.2](../overview.md#82-ready); `election.threshold` in [db/Design.md §4](../../db/Design.md#4-tables) (only `CHECK (threshold >= 2)`).

**Scenario.**
- The exclusion rule applies to authorities too.
- If only 1 of 3 configured authorities registers, then *n* = 2 (that authority plus Core) and *t* = 2. Core plus one authority now hold the whole key, and the organizer was never told.
- If too few register (*n* < *t*), the DKG cannot complete after the BBSC is already deployed, which leads into CONS-01.
- Nothing checks *t* ≤ *n* after exclusion.

**Options.**
1. **(Recommended) Starting requires every configured authority to be registered.** Otherwise `start` is refused. Core also checks *t* ≤ *n* and the backend's bound (SEC-07). *Refines [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle): exclusion applies to voters only.*
2. **Allow exclusion with explicit confirmation.** The Interface must confirm, and is shown the new *n* and collusion bound.
3. **Document only.**

### SEC-09 One voter can stall the move to Finishing

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | contract, Core |

**Affected:** [overview §8.5](../overview.md#85-stopped) ("when none remain, the attempt moves to Finishing"); `postTally` ("requires no pending ballot") in [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual); [ballot submission §4](../protocols/ballot-submission.md#4-re-voting-and-rejections) and §8; [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap); [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets); security model T4.

**Scenario.**
- A self-pay voter, or an aided voter using a third-party bundler, submits tens of thousands of ballots. Under `last_counts` each one is accepted; under `single`, each new one is accepted as soon as the previous one is rejected.
- With the `offchain` strategy, each ballot costs only a hash and a URI on chain.
- Every ballot must have a status before `postTally`. `ZkComputeLoad::Verify` makes each verification heavier.
- The attempt sits in Stopped, which has no deadline (UX-09), for hours or days.
- Rate limits exist only at Core's own endpoint, which this voter bypasses.

**Options.**
1. **(Recommended) Cap ballots per leaf on chain, and verify newest first.**
   - The BBSC enforces `max_ballots_per_leaf` (for example 5–10) on every path.
   - Under `last_counts`, Core verifies the newest ballot first. Once a later ballot is verified, earlier ones are marked superseded without verification.
   - Stopped gets a deadline.
   - *Amends [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) ("never" becomes "up to the cap"); refines [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).*
2. **Cap only rejected ballots per leaf.** *Amends [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).*
3. **Status quo:** rate limits at Core plus autoscaling. The attack remains possible.

### SEC-10 Off-chain ballots make validity depend on availability

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | doc, Core |

**Affected:** [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability); [ballot submission §5](../protocols/ballot-submission.md#5-verification-and-inclusion) step 2; [data formats §4](../protocols/data-formats.md#4-large-data-and-blob-references).

**Scenario.**
- A self-pay voter posts `(hash, ipfs://CID)` but withholds the bytes, or they sit only on a node that goes offline.
- Core cannot fetch them. Either the ballot stays pending and Stopped never ends, or Core rejects it as "unavailable", a reason no document defines.
- If the data appears later, an auditor finds a valid ballot that was not counted.
- If verifiers re-verify (SEC-02 option 1), they may see different availability than Core did, so they don't attest, and the attempt fails.
- The point is that availability is not something everyone can check the same way, but the counted set must be identical for everyone.

**Options.**
1. **(Recommended) Ballots never use `offchain`.**
   - Ballots go in `calldata` (cheap on L2s since EIP-4844) or `storage`.
   - `offchain` is kept for large public objects: EvK, CRS, DKG messages and the leaf list. Their availability is checked before the next step can begin.
   - *Refines [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability).*
2. **Availability rule.**
   - A ballot whose bytes Core cannot fetch within *X* hours becomes `rejected(unavailable)`, and verifiers treat that as final.
   - Core pins aided ballots during pre-verification.
   - *Refines [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability).*
3. **Core uploads the ballots it relays.** Clients upload only for self-pay. Core already sees relayed ballots, so this gives it no new censorship power. *Amends the [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) rationale.*

### SEC-11 Nobody checks the tally width

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | client, CLI |

**Affected:** [ballot types §1.2](../protocols/ballot-types.md#12-widening-and-overflow) ("Core-API MUST compute W at Starting"); [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) (the module checks that *T* has "the tally width", not that the width is enough).

**Scenario.**
- If Core records a *W* that is too small, by mistake or on purpose, counts silently wrap around modulo 2^*W*.
- The tally is deterministic, so verifiers reproduce the same wrapped value and attest to it.
- The result looks valid.

**Options.**
1. **(Recommended)** Verifiers, `rayshomar-cli verify` and the decryption module recompute the minimum *W* from the published leaf list and the parameters, and refuse if the recorded *W* is smaller. No ADR conflict.
2. The BBSC checks *W* at `initialize`, from a voter count and maximum weight carried in the configuration.
3. A fixed, generous *W* per type (for example 32 bits), at some extra compute cost.

### SEC-12 Backend ID and WASM digests are self-declared

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | CLI, client, process |

**Affected:** [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) (`backend_id` recorded, `verify` flags it); [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving) step 4 ("Core-API writes the digests"); `verify` in [wasm/Design.md §9](../../wasm/Design.md#9-local-use-rayshomar-cli) ("flags … unknown WASM digests"); [key generation §2](../protocols/key-generation.md#2-outputs).

**Scenario.**
- A self-hosting Core operator builds with `insecure-dev`, serves development modules, pins *their* digests, and records `backend_id = zama-threshold/v1`.
- `verify` cannot flag "unknown" digests, because no list of known digests exists.
- `verify` does not re-check the DKG transcript, so a faked key generation goes unnoticed.
- `insecure-dev` is compiled out of official releases, but nothing stops a self-built Core.

**Options.**
1. **(Recommended) Signed release manifest.**
   - Maintainers sign the module digests and backend IDs of each release, built reproducibly.
   - Key-holder and voter clients and `verify` refuse unknown digests.
   - `verify` re-checks the DKG transcript with the declared backend.
   - *Refines [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) and the [BA-02](../adr/Base_Architecture.md#ba-02-design-principles) P4 follow-up.*
2. **On-chain release registry,** governed by a maintainers' multisig.
3. **Document only.**

### SEC-13 Crypto-shredding is defeated by backups

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | Core, client, doc |

**Affected:** security model §3 ("MUST destroy it"); [db/Design.md §4](../../db/Design.md#4-tables) (`key_material.data` set to NULL, `kek_id`); [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share); [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent); [key generation §6](../protocols/key-generation.md#6-storing-dsk-shares).

**Scenario.** *Crypto-shredding* means making data unreadable by destroying the key that encrypts it.
- Setting the share's row to NULL does not remove it from earlier DB backups. If the key-encryption key is long-lived and shared across attempts (`kek_id` suggests it is), a backup plus that key recovers the share years later.
- Authorities' sealed shares in browser storage, and their backups, are deleted only if the authority acts on a reminder.
- The ballots stay public forever, so any later leak of *t* shares decrypts every ballot of that election. The documents never say that there is no *everlasting privacy*, meaning privacy that survives a later key compromise.

**Options.**
1. **(Recommended) Per-attempt key, destroyed in the secret backend.**
   - Each attempt's share is wrapped under a per-attempt key that exists only in the secret backend (KMS/HSM). That key is deleted at the terminal state, which makes backups useless.
   - Authority clients delete sealed shares automatically at the terminal state.
   - Security model §5 states that everlasting privacy is not provided.
   - *Refines [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share) and [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent).*
2. **Exclude `key_material` from backups** (an operational rule).
3. **Proactive share refresh,** if the chosen backend supports it (❓).

### SEC-14 Role checks rest on the SAC alone

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | contract |

**Affected:** [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual) and §3; [eligibility §4](../protocols/eligibility.md#4-on-chain-checks); [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship).

**Scenario.**
- `postDkgMessage(round, to, data)` and `postPartialDecryption(data)` carry no leaf or party index. Calls arrive from the shared SAC, so the BBSC cannot tell *which* authority posted.
- `submitBallot(leaf, data)` gets only a leaf hash, so the BBSC cannot tell a voter leaf from an authority leaf.
- A SAC bug in step 4 of `validateUserOp` would let an authority vote, or a voter post DKG messages.

**Options.**
1. **(Recommended)** Authority functions take the `leaf`. The BBSC checks that the leaf is in its party list (it already stores the authority leaves), and `submitBallot` rejects party-list leaves. This is defense in depth.
2. Separate SACs for authorities and voters.
3. Separate Merkle trees per role.

### SEC-15 Verification flags are not write-once

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | contract, doc |

**Affected:** `postVerification` ("sets verified / rejected") in [contracts/Design.md §2.3](../../contracts/Design.md#23-functions-conceptual); [ballot submission §4](../protocols/ballot-submission.md#4-re-voting-and-rejections).

**Scenario.**
- Nothing forbids overwriting a flag. Under `single`, Core rejects ballot 1, the voter submits ballot 2, and Core then flips ballot 1 to `verified`. Two countable ballots now exist for one leaf.
- Separately, the BBSC marks earlier ballots `superseded` at submission, yet a superseded ballot counts again if the later one is rejected. The word means two different things.

**Options.**
1. **(Recommended)** Flags are write-once (`submitted → verified | rejected`, final). "Counted" is computed from the flags, not stored as a status.
2. Allow overwrites only before the end time, logging each change.
3. Document the current behavior.

### SEC-16 The proof of possession is not fresh

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | protocol |

**Affected:** `reg_msg` in [eligibility §2](../protocols/eligibility.md#2-registration-state-ready); [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) (reset).

**Scenario.**
- `reg_msg` carries no attempt number or nonce. After a reset meant to purge compromised credentials, anyone holding an old `(credential, PoP)` pair can re-register it. That is Core and the Interface, both of which stored it.
- Low severity, because the Interface can already register any key it likes (SEC-05).

**Options.**
1. **(Recommended)** Add the attempt number, or a Core-issued challenge, to `reg_msg`. Carried-over registrations keep their original PoP, so carry-over still works. No ADR conflict.
2. Keep `reg_msg` as it is, but have Core refuse a PoP it has already seen once a reset has happened.
3. Document only.

### SEC-17 Sequencers and validators control time and inclusion

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Likely | doc |

**Affected:** security model §2 (chain row), T9 and T11; [overview §7.1](../overview.md#71-deployment-targets).

**Scenario.**
- On an L2, the sequencer sets `block.timestamp` within the protocol's bounds and decides which transactions get in.
- Forced inclusion through L1 typically takes hours, longer than many voting windows.
- On a permissioned chain, the validators may be the organizer.
- None of this is in the threat table. T9 covers censorship by Core and bundlers only.

**Options.**
1. **(Recommended)** Add a threat row. Document per target the timestamp drift and the forced-inclusion delay (measure them per chosen chain), and prefer voting windows longer than that delay. On permissioned chains, list the chain operator in the trust table.
2. Exclude permissioned chains from privacy and integrity claims.
3. Document only.

### SEC-18 Sponsored-gas accounting gaps

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Likely | contract |

**Affected:** [contracts/Design.md §4](../../contracts/Design.md#4-psc-paymaster-smart-contract); [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship); fee check in [overview §8.3](../overview.md#83-starting).

**Scenario.**
- The PSC pays for UserOps that pass validation but revert. Examples: a second ballot under `single` while the first is pending, or ballots after an early `stop()`.
- The budget formula is still ❓. If it assumes one ballot per voter, re-votes and retries by some voters can use up the budget of others.
- Elections funded by the same DSC are isolated by per-election budgets, so the handoff's cross-election lead does not hold.

**Options.**
1. **(Recommended)**
   - The staked PSC reads the BBSC's phase and the leaf's pending state during validation. ERC-7562 rule STO-033 allows a staked paymaster read-only access to other contracts.
   - It returns `validUntil` = end time, since `TIMESTAMP` is banned during validation.
   - The budget is sized as *N* × per-leaf cap, plus authority messages.
   - *Refines [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship).*
2. Size the budget generously and accept some wasted gas.
3. Document only.

## 4. Findings: privacy

### PRIV-01 Re-voting is public, so it resists coercion only weakly

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | doc (research for a real fix) |

**Affected:** [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap); security model T10 and §5.

**Scenario.**
- A coercer who learns the voter's credential can watch the chain for a later ballot from that leaf. Learning it is easy: make the voter vote on the coercer's phone, or ask for the SPK.
- A coercer who takes the key or passkey can simply vote last, just before the deadline.
- [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) and T10 present re-voting as the coercion mitigation without these limits.

**Options.**
1. **(Recommended) Document the limit.** T10's residual risk reads: "overrides are publicly visible per credential, and a coercer holding the key can vote last". The Interface gives voters guidance on this. *Doc only.*
2. **Research coercion-resistant credentials,** such as JCJ-style fake credentials or anonymous re-voting. *Would later supersede [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).*
3. **Present re-voting as "change your mind" only,** and drop the coercion claim.

### PRIV-02 There is no minimum anonymity set

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | contract, client |

**Affected:** [threshold decryption](../protocols/threshold-decryption.md); [ballot types §1.4](../protocols/ballot-types.md#14-invalid-ballot-count); security model S1 ("beyond what the final result reveals").

**Scenario.**
- The *anonymity set* is the group of ballots a single vote hides among.
- With 3 voters, a unanimous result reveals every ballot. With 1 counted ballot, the "tally" *is* that ballot.
- The invalid count, turnout and public submission times narrow things further.
- Nothing stops decryption of tiny tallies. SEC-02 shows how Core could even manufacture one.

**Options.**
1. **(Recommended)** Add `min_counted`: a protocol-wide minimum that elections may raise. The BBSC and the decryption module enforce it, and the Interface warns organizers of small electorates. *Refines [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations).*
2. Only warn in the Interface.
3. Document only.

### PRIV-03 Reused passkeys link a voter across elections

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | client |

**Affected:** [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes); `webauthn` backend in [wasm/Design.md §4](../../wasm/Design.md#4-module-signing).

**Scenario.**
- The passkey's own P-256 key is the SPK. A site usually has one passkey per user, so the same SPK appears in every election, and anyone can link a voter's participation across elections and organizations.
- Avoiding that means a new passkey per election, which clutters the user's password manager.
- WebAuthn signatures are posted on chain inside UserOps. They include `authenticatorData` (flags and a signature counter that can fingerprint a device) and `clientDataJSON` (the origin).

**Options.**
1. **(Recommended) A fresh key per election, derived from the passkey.**
   - The signing module derives the key from the passkey's PRF output, using the election and attempt as input, and signs raw (no WebAuthn data on chain).
   - The passkey only unlocks the key.
   - Trade-off: the key exists in page memory while signing (SEC-01).
   - *Amends [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes) (WebAuthn assertion signatures become optional).*
2. A new passkey per election.
3. Document the linkability.

### PRIV-04 The Interface keeps the identity mapping

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Affected:** [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) point 3; security model T13; [eligibility §5](../protocols/eligibility.md#5-privacy-notes).

**Scenario.**
- Registration passes through the Interface, which therefore learns person ↔ credential, and through that person ↔ ballot timing and re-votes, for as long as it wants.
- Core's retention period erases only Core's copy, and Core's own DB backups keep it.

**Options.**
1. **(Recommended)** Core publishes "client obligations" (P5 lets Core define them): do not store credentials after registration, and follow the election's retention period. Direct client-to-Core registration with a token reduces exposure, and the backup policy covers the mapping. *Doc only.*
2. Make token registration the default for voters.
3. Document only.

### PRIV-05 Public weights reveal holdings

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Affected:** [eligibility §3](../protocols/eligibility.md#3-the-eligibility-tree-state-starting) (weight in the leaf); [ballot types §1.3](../protocols/ballot-types.md#13-weighting).

**Scenario.** Shareholder weights in the published leaf list reveal each credential's holding. Public weights are inherent to a publicly recomputable weighted tally.

**Options.**
1. **(Recommended)** Document it, and allow weight rounding (buckets) per election.
2. Encrypted weights with a proof of correct weighting (research).
3. Document only.

### PRIV-06 Network metadata

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Affected:** [ballot submission §2.3](../protocols/ballot-submission.md#23-bundler-api-keys); security model §5.

**Scenario.**
- Core's bundler endpoint sees the participant-scoped API key, the IP address and the ballot's timing together.
- RPC, bundler and IPFS providers see IP addresses next to leaves.

**Options.**
1. **(Recommended)** Document it, and give operators guidance: no IP logging at the bundler endpoint, short log retention.
2. Proxy client traffic through a relay that strips IP addresses.
3. Document only.

### PRIV-07 Self-pay wallets are linkable

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Scenario.** A self-pay EOA links the ballot to the wallet's history and funding sources.

**Options.**
1. **(Recommended)** Document it, and recommend a fresh address (noting that funding it can still link it).
2. Prefer the aided path in the Interface.
3. Document only.

## 5. Findings: UX, consistency and feasibility

### UX-01 Voters must register before voting starts

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | contract, Core, doc |

**Affected:** [overview §8.2](../overview.md#82-ready); [eligibility §2](../protocols/eligibility.md#2-registration-state-ready); [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle); invariant "eligibility never changes after unlock" in [contracts/Design.md §2.4](../../contracts/Design.md#24-invariants).

**Scenario.**
- Every voter must make two visits: register in Ready, then vote in InProgress. Anyone not registered when Starting begins is out.
- A voter who loses their key after Starting cannot use the aided path, and cannot switch to self-pay, because the payment mode is fixed by the leaf.
- Most voters expect to open a link during the voting window and vote. Requiring a second visit typically loses a large share of them.

**Options.**
1. **(Recommended) Append-only eligibility batches until a registration deadline.**
   - After unlock, Core may add batches of leaves, each with a new root registered on the SAC and BBSC and a published leaf list, until a configurable deadline before the end.
   - Late registrants can still vote.
   - Voters who lost their key re-register; the old leaf is revoked on chain, and the revocation is public.
   - *Amends [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) and the contracts invariant.*
   - Security cost: the stuffing of SEC-05 can now be timed after seeing turnout, so the deadline matters.
2. **Long Ready phase and UX nudges:** register at invitation time, reminders, a visible countdown to the freeze. Interface only; no ADR change.
3. **Lost-key re-registration only:** a revocation list, but no late newcomers. *Amends [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle).*

### UX-02 Authorities must stay present through a long DKG

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | client |

**Affected:** [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent); [key generation §4–§5](../protocols/key-generation.md#4-message-transport); [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent).

**Scenario.**
- Each DKG round needs on-chain messages sent as UserOps, so every round costs block time, confirmations and bundler latency.
- A passkey-held SSK needs the user to approve every signature.
- Mobile browsers suspend background tabs.
- Round deadlines abort the whole session, which then hits CONS-01.
- The passphrase backup adds another step at the end.

**Options.**
1. **(Recommended)** A native key-holder agent that runs unattended (same as FEAS-02 option 1), with the DKG scheduled as a ceremony at an agreed time. *Supersedes former ADR-0017.*
2. A robust backend that tolerates dropouts, plus long per-round deadlines and resumable sessions. *Refines former ADR-0017.*
3. Hosted key-holder nodes run by independent operators. *Changes the trust model.*

### UX-03 Pending verification can cost the retry

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Confirmed | contract, Core |

**Affected:** [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) (negative consequence); [ballot submission §4](../protocols/ballot-submission.md#4-re-voting-and-rejections).

**Scenario.**
- Under `single`, ballots that skipped Core's pre-verification (self-pay, other bundlers) wait for asynchronous verification. No deadline exists for posting the flag.
- A rejection posted after the end time leaves the voter no way to retry. SEC-02 shows Core could also delay flags on purpose.

**Options.**
1. **(Recommended)** Core must post each flag within *X* minutes of inclusion. If a ballot is still pending after *X*, the BBSC lets the leaf submit again; the older pending ballot is then superseded. *Refines [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap).*
2. Self-pay clients verify their own proof before sending. This needs a WASM-side proof check; whether TFHE-rs's JS API can verify a list that needs casting without a server key is ❓.
3. Document only.

### UX-04 Proving on low-end phones

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | research, client |

**Affected:** [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption) (performance); [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets); [ballot types §3](../protocols/ballot-types.md#3-open-questions).

**Scenario.** A voter on a low-end phone must:
- download the TFHE WASM (several MB), the EK and the CRS (which grows with `crs_max_bits`);
- build the proof, possibly single-threaded.

The two thread-pool modes put requirements on the Interface:
- COOP/COEP headers, which break many third-party embeds;
- or a `coordinator.js` served from the web root.

There is no target device or time budget.

**Options.**
1. **(Recommended)** Set a v1 target ("proof in under *N* s on device class *D*") and benchmark before freezing ballot sizes. Then limit candidates and ranks per type so they fit, and publish the hosting requirements as part of the client obligations (PRIV-04).
2. Make `ZkComputeLoad` selectable per election. *Amends [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets).*
3. Document only.

### UX-05 Silent zeroing puts the burden on every client

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | client, doc |

**Affected:** [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization); [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework).

**Scenario.**
- The official module refuses to encrypt invalid choices. A third-party client that follows P5, or a module version that differs from Core's, could still produce ballots that sanitization silently zeroes.
- The voter is never told. Even `report_invalid` gives only a total.

**Options.**
1. **(Recommended)** Publish ballot-type test vectors, and make the shared crate's `validate` the only supported path. Default `report_invalid` to true, so a spike in invalid ballots becomes visible.
2. Test vectors only.
3. Document only.

### UX-06 The inclusion check trusts the host's RPC

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | client, doc |

**Affected:** [ballot submission §5](../protocols/ballot-submission.md#5-verification-and-inclusion) ("directly from the chain"); `check_inclusion` in [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption); security model S6.

**Scenario.** In the browser, "directly from the chain" means through an RPC endpoint that the Interface or Core chooses. Either one can lie about inclusion.

**Options.**
1. **(Recommended)** Show the voter a receipt: the payload hash and the transaction hash, with a link to an independent block explorer. Also document the CLI check.
2. Let the voter choose the RPC endpoint in the client.
3. Document only.

### UX-07 Alternatives to Core's relay are impractical

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Likely | doc |

**Affected:** security model T9; [ballot submission §2.3](../protocols/ballot-submission.md#23-bundler-api-keys).

**Scenario.**
- Public bundlers usually require an account or API key.
- Self-pay needs a funded wallet on one specific L2, chosen at registration.
- So "use another bundler or self-pay" is not a realistic way around censorship for most voters.

**Options.**
1. **(Recommended)** The Interface integrates at least two independent bundlers, and T9 states the limit.
2. Allow switching the payment mode until the freeze. This already works by re-registering; document it.
3. Document only.

### UX-08 Organizer friction

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc, Interface |

**Scenario.** Organizers face several steps with no guidance:
- a Safe budget approval per election ([BA-14](../adr/Base_Architecture.md#ba-14-deployer-contract)), against an unknown fee formula (❓);
- deciding on carry-over for a new attempt;
- recruiting authorities and independent verifiers, who need native hardware (FEAS-04).

There is no "organizer checklist".

**Options.**
1. **(Recommended)** Write an organizer guide with a pre-flight checklist, and expose the fee estimate early in Ready.
2. Offer budget periods (one approval per quarter) instead of per-election approvals. *Refines [BA-14](../adr/Base_Architecture.md#ba-14-deployer-contract).*
3. Document only.

### UX-09 Missing deadlines

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

**Scenario.**
- The attestation deadline is ❓ ([BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)), and the decryption-window length is not specified.
- Stopped has no deadline at all (SEC-09).
- None of them has a default, so the results delay is unbounded.

**Options.**
1. **(Recommended)** Define all three with defaults in one ADR.
2. Leave them per election, with no defaults.

### CONS-01 The Starting to Ready retry after deployment

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | doc, contract, DB |

**Affected:** [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) ("aborted DKG … return the same attempt to Ready"); [overview §8](../overview.md#8-election-life-cycle) diagram, §8.1 and §8.3 step 4; [key generation §5](../protocols/key-generation.md#5-coordination-and-failure); [contracts/Design.md §2.2](../../contracts/Design.md#22-phases); `dkg_session` in [db/Design.md §4](../../db/Design.md#4-tables) ("a retry within Starting replaces it"); `session_id` in [key generation §1](../protocols/key-generation.md#1-parties-and-parameters).

**The contradiction.**
1. A DKG abort happens *after* the BBSC is deployed with the frozen root and configuration. Ready allows editing both, so either a new BBSC is deployed or the edits cannot take effect:
   - a new BBSC means two BBSCs per attempt, which contradicts [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) and the single `election_attempt.bbsc_address`;
   - keeping the old BBSC makes Ready's edits meaningless.
2. Re-running the DKG on the same BBSC reuses `session_id = keccak256(… ‖ bbsc_address)`, and `postDkgMessage` has no session parameter. Messages from the aborted run and the retry get mixed.
3. The abandoned BBSC stays `Locked` forever, with no on-chain record of the abort. That contradicts [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)'s "on-chain history stays honest".

**Options.**
1. **(Recommended) A DKG abort ends the attempt.**
   - A new BBSC function `abort(reason)` moves Locked → Failed.
   - The election opens a new attempt, with carry-over per [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle).
   - A fee-check failure, which happens before deployment, still returns to Ready.
   - *Amends [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions); refines [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) (fail also from Locked).*
2. **Retry the DKG in place.** Stay in Starting with the same BBSC and frozen participants. `session_id` includes a DKG counter, and after *N* failures the attempt fails. *Amends [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions).*
3. **Several BBSCs per attempt.** *Amends [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions); DB change.* Not recommended, because auditors would have to follow several contracts for one attempt.

### CONS-02 T12 is stale

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

Security model T12 says "SAC may only call `BBSC.submitBallot`". Since [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) it also calls authority functions, and those are sponsored too. **Fix:** update T12 and add authority-message budgets. (No real alternative.)

### CONS-03 Never costs the vote versus limits

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

[BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) says a rejection "never" costs the vote. The PSC's per-leaf submission limit ([contracts/Design.md §4](../../contracts/Design.md#4-psc-paymaster-smart-contract)) and the rate limits ([ballot submission §8](../protocols/ballot-submission.md#8-limits)) can make it cost the vote.

**Options.**
1. **(Recommended)** Restate it as "up to the per-leaf cap" in the ADR that settles SEC-09.
2. Exempt rejected ballots from the per-leaf limit, which reopens SEC-09.

### CONS-04 Integer entry ranges are block-aligned

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

**Affected:** [ballot types §2.2 and §2.3](../protocols/ballot-types.md#23-scorev1).

**Facts.** In TFHE-rs 1.8.1, expanding a proven list forces each boolean block to 0 or 1, and each integer block to have no carries. Each block then holds a value in [0, `message_modulus`).

**The problem.**
- An integer entry can therefore hold any value up to 2^(bits per block × blocks) − 1, not up to 2^*k* − 1 for an arbitrary *k*.
- `score/v1` uses *k* = ⌈log₂(score_max + 1)⌉, and the budget mode of `multi_choice` uses `FheUint<k>`. When *k* is not a multiple of the block width, the upper-bound check is needed even when score_max = 2^*k* − 1.
- The guarantee also depends on expanding with the casting server key, the sanitizing mode. The no-casting mode skips sanitization.

**Fix:** state widths as block-aligned, make `Valid` always check the declared upper bound, and require the sanitizing expansion mode.

### CONS-05 RFC 2119 misuse in key generation

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc |

[Key generation §2](../protocols/key-generation.md#2-outputs) says "No coalition of fewer than *t* parties MAY learn anything" and "No single party MAY know the CRS's secret randomness". In RFC 2119, MAY grants permission, so these lines read as allowing what they mean to forbid. **Fix:** "MUST NOT be able to learn" (and align with SEC-07).

### CONS-06 Transition wording and the state diagram

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

- The title of the governance decision (now in [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) and overview §3 say the Interface requests "every transition". Most transitions are in fact automatic: Starting by the start time, Stopped by the end time, Finishing, Finished and Failed. [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)'s decision text does mention deadlines.
- The [overview §8](../overview.md#8-election-life-cycle) diagram draws `Cancelled → Ready` and `Failed → Ready`, which suggests the *same* attempt returns. In fact a new attempt starts.

**Fix:** reword the overview, and label those edges "new attempt (new BBSC)" or draw them at election level.

### CONS-07 Security-model statements to update

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

Independent of which options are chosen, these statements are currently inaccurate:
- §2: the Interface and Core rows (SEC-01, SEC-02, SEC-05);
- S2 (SEC-05), S9 (SEC-01), the S1 collusion bound (SEC-07);
- T1, T6, T9, T10 and T12 (SEC-01, SEC-05, UX-07, PRIV-01, CONS-02);
- §5: the no-chain bullet (SEC-03), and a missing "no everlasting privacy" bullet (SEC-13).

These are updated together with the accepted fixes.

### CONS-08 DB schema gaps

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

[db/Design.md](../../db/Design.md) has nowhere to store:
- the attestation and decryption deadlines;
- `params_hash`, `zk_compute_load` and `backend_id` on the attempt (the backend is stored only on `dkg_session`);
- `min_counted` and `max_ballots_per_leaf`;
- verifier public keys (if SEC-03 option 1 is chosen).

Two smaller points:
- `registrations_reset` is `NOT NULL` but means nothing for attempt 1 (needs a default of false).
- `participant.external_id` is unique per `(election_id, role)`, so the same person may be both a voter and an authority. Decide whether that is intended.

### CONS-09 Glossary gaps

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

[Overview §12](../overview.md#12-notation-and-glossary) lacks these terms used across the docs:
- Safe and Safe module;
- verifier set, *k*, decryption window, attestation deadline;
- counted list, leaf, party list and party index;
- session ID, backend ID, superseded.

### FEAS-01 Commercial use of TFHE-rs needs a patent license

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Confirmed | business, research |

**Affected:** [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend), [key generation §7](../protocols/key-generation.md#7-backends) (which mention only the KMS license).

**Fact.** The TFHE-rs README FAQ says: "Zama's libraries are free to use under the BSD 3-Clause Clear license only for development, research, prototyping, and experimentation purposes. However, for any commercial use of Zama's open source code, companies must purchase Zama's commercial patent license." Zama's TKMS page likewise lists the free tier as personal use, prototyping, evaluation and research.

This covers TFHE-rs itself, which every part of Rayshomar uses, not only the threshold KMS. It affects Raygostaran's product and any organization that self-hosts Core commercially.

**Options.**
1. **(Recommended)** Obtain the license terms before v1, and record the dependency in a new ADR: cost model, and who needs a license (Raygostaran, self-hosters, CLI users).
2. **Evaluate a scheme without this dependency,** for example threshold exponential ElGamal with ZK validity proofs, as in ElectionGuard or Helios. It covers all v1 ballot types, because they are additive. *Would supersede [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization) and [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend), and the FHE premise.* Research.
3. Proceed and decide at launch. Risk of a late blocker.

### FEAS-02 Browser threshold key generation is very likely infeasible

| Severity | Confidence | Fix effort |
|---|---|---|
| High | Likely | research, client |

**Affected:** [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) (authority messages via the SAC); [key generation §4](../protocols/key-generation.md#4-message-transport).

**Facts.**
- Zama describes key generation as the most expensive part of its threshold suite. TKMS runs as a gRPC service on server nodes.
- Threshold generation of a TFHE server key (EvK) moves large amounts of data between parties.
- The design routes every DKG message through the BBSC as sponsored UserOps, with IPFS uploads from the browser.

**Options.**
1. **(Recommended) A native key-holder agent now.**
   - Authorities run the DKG and partial decryption in `rayshomar-cli` or a desktop agent, and use the browser only for status and approval.
   - Bulk DKG traffic travels off chain (directly or through IPFS) with hashes on chain.
   - This also fixes SEC-01 (b).
   - *Supersedes former ADR-0017; refines [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship).*
2. **Keep former ADR-0017 and benchmark first** (status quo). Risk of a late redesign.
3. **Hosted key-holder nodes** run by independent operators, to whom authorities delegate. *Supersedes former ADR-0017; node operators become key holders.*
4. **A lighter scheme** (FEAS-01 option 2).

### FEAS-03 Tally recomputation must be bit-exact

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Speculative | research, protocol |

**Affected:** [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework) ("deterministic functions"); [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) (comparing hashes); the parallel "tree reduction" of the Tally worker in [src/Design.md §6](../../src/Design.md#6-background-workers).

**Facts.**
- Verifiers compare their *T* with Core's by hash, so every byte must match.
- TFHE-rs documents classic PBS as deterministic, while multi-bit PBS is deterministic only with `set_deterministic_pbs_execution(true)`.
- Carry propagation depends on the order of operations.
- The PBS uses floating-point FFTs with CPU-specific SIMD paths (AVX2/AVX-512) and an optional GPU backend. No document promises identical bytes across machines.

**Options.**
1. **(Recommended)**
   - Specify a canonical computation: the exact order of operations and carry propagation, classic or deterministic PBS, and a reference backend.
   - Add CI tests that compare tally bytes across CPU types.
   - Benchmark before implementation.
2. Verifiers attest to the counted list and their own tally hash, and decryption proceeds on any *T* matched by *k* verifiers. This still needs determinism among the verifiers.
3. Research a way to check equality of two tallies without exact bytes.

### FEAS-04 Verification cost is multiplied across parties

| Severity | Confidence | Fix effort |
|---|---|---|
| Medium | Likely | research |

**Scenario.** The cost is incurred several times over:
- Core verifies every proof (heavier under [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)) and sanitizes every ballot (several PBS each).
- Each verifier repeats the sanitization, and with SEC-02 option 1 also the proof verification.
- Each verifier downloads the EvK (tens to hundreds of MB).

Small independent verifiers, such as NGOs or observers, need server-class hardware for large elections.

**Options.**
1. **(Recommended)** Benchmark both `ZkComputeLoad` settings and the sanitization of each ballot type at target sizes. Then publish verifier hardware requirements, and revisit [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) if verification dominates.
2. Use GPU acceleration for verifiers.
3. Document only.

### FEAS-05 ERC-4337 validation constraints

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | contract |

[ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) mostly permits the design:
- It allows the P-256 precompile defined in EIP-7951 during validation (OP-062).
- EIP-7951 is live on Ethereum L1 since Fusaka, December 2025 ([announcement](https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement)). RIP-7212 uses the same address 0x100 on many L2s, but bundler allow-lists vary.
- Staked senders have no mempool limit (SREP-040).
- A staked paymaster may read other contracts' storage read-only (STO-033).
- `TIMESTAMP` is banned during validation (OP-011), so the time window must use `validUntil`.

Residual risks:
- NaaS bundler support for heavily shared staked senders;
- the cost of the Solidity P-256 fallback;
- size limits for large calldata UserOps.

**Fix:** a test matrix per target chain and bundler before v1.

### FEAS-06 IPFS pinning is not permanent

| Severity | Confidence | Fix effort |
|---|---|---|
| Low | Confirmed | doc, ops |

**Scenario.**
- P6 promises verification "forever", but IPFS data survives only while someone pins it.
- If Core stops operating, off-chain ballots, keys and DKG messages can disappear.

**Options.**
1. **(Recommended)** Keep ballots on chain (SEC-10 option 1). For the remaining public objects, require at least two independent pinners (verifiers, auditors) or an archival layer.
2. An archival layer only.
3. Document only.

### FEAS-07 Seeded encryption exists

| Severity | Confidence | Fix effort |
|---|---|---|
| Info | Confirmed | doc |

TFHE-rs 1.8.1 offers `build_with_proof_packed_seeded` in both Rust and the JS API: deterministic encryption of a proven list from a seed. The [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) follow-up "Verify TFHE-rs support for seeded encryption" can be closed. A Benaloh challenge is feasible on the library side.

---

## 6. Handoff leads and their outcome

| Lead (handoff §5) | Outcome |
|---|---|
| 5.1.1 Circular verifier trust | Confirmed → SEC-04, SEC-01 (d) |
| 5.1.2 Stuffing via absent voters | Confirmed → SEC-05 |
| 5.1.3 Self-pinned WASM hashes, page JS | Confirmed → SEC-01 (b, c), SEC-12 |
| 5.1.4 CRS trapdoor and range checks | **Mostly discarded.** TFHE-rs 1.8.1 forces boolean blocks to 0/1 and integer blocks to carry-free during expansion, even if the proof were forged. Residual: CONS-04. A forged proof could still break padding-bit assumptions, so the CRS ceremony remains a requirement. |
| 5.1.5 Wrongful rejections | Confirmed and worse → SEC-02, UX-03 |
| 5.1.6 Concentration of power in Core | Confirmed → SEC-02, SEC-06, SEC-07, SEC-08 |
| 5.1.7 Sponsored-gas drain across elections | **Partly discarded.** Per-election budgets in the PSC isolate elections. Residual → SEC-18 |
| 5.1.8 Verification DoS | Confirmed → SEC-09 |
| 5.1.9 Partial-decryption binding | **Mostly fine.** `postTally` is a one-time phase change, and partials verify against *T*. Hardening: bind `session_id`, `tally_hash` and the party index in the proof transcript. Related → SEC-06 |
| 5.1.10 Role confusion in the shared tree | Confirmed (defense-in-depth gap) → SEC-14 |
| 5.1.11 Timestamps | Confirmed → SEC-17 |
| 5.1.12 `insecure-dev` guard | Confirmed → SEC-12 |
| 5.1.13 No-chain equivocation | Confirmed → SEC-03 |
| 5.1.14 Weights and overflow | Confirmed → SEC-11. The width formula itself is conservative. |
| 5.1.15 Carry-over and PoP replay | Confirmed, low → SEC-16 |
| 5.2.1 Public re-voting | Confirmed → PRIV-01 |
| 5.2.2 Self-pay linkability | Confirmed → PRIV-07 |
| 5.2.3 Public weights | Confirmed → PRIV-05 |
| 5.2.4 Small elections | Confirmed → PRIV-02 |
| 5.2.5 Interface retention | Confirmed → PRIV-04 |
| 5.2.6 Network metadata | Confirmed → PRIV-06 |
| 5.3.1 No late registration | Confirmed → UX-01 |
| 5.3.2 Browser DKG | Confirmed → UX-02, FEAS-02 |
| 5.3.3 Proof time and hosting | Confirmed → UX-04 |
| 5.3.4 Silent zeroing | Confirmed, low → UX-05 |
| 5.3.5 Pending verification under `single` | Confirmed → UX-03 |
| 5.3.6 Self-pay needs a funded wallet | Confirmed → UX-07 |
| 5.3.7 IPFS upload credentials let Core censor | **Discarded as stated.** CIDs are content addresses, so a client can upload anywhere. Residual availability problem → SEC-10 |
| 5.3.8 Inclusion check needs an RPC | Confirmed → UX-06, SEC-01 (c) |
| 5.3.9 Results delay | Confirmed → UX-09 |
| 5.3.10 Organizer friction | Confirmed → UX-08 |
| 5.4.1 Starting → Ready retry | Confirmed → CONS-01 |
| 5.4.2 Transition wording ([BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)) | Minor → CONS-06 |
| 5.4.3 Security-model statuses | Confirmed → CONS-07 |
| 5.4.4 DB schema coverage | Confirmed → CONS-08 |
| 5.4.5 Glossary gaps | Confirmed → CONS-09 |
| 5.5.1 Browser threshold keygen | Likely infeasible → FEAS-02 |
| 5.5.2 EvK size and distribution | → FEAS-04, UX-04 |
| 5.5.3 Sanitization cost × verifiers | → FEAS-04 |
| 5.5.4 P-256 gas under ERC-7562 | **Mostly fine** → FEAS-05 |
| 5.5.5 Zama KMS license and browser use | Confirmed and broader → FEAS-01, SEC-07, FEAS-02 |
| 5.5.6 Pinning vs P6 | Confirmed → FEAS-06 |
| 5.5.7 Seeded encryption | **Resolved positively** → FEAS-07 |

New findings not in the handoff: SEC-01 (a) authority impersonation, SEC-02 (flags as an oracle), SEC-03, SEC-06, SEC-07, SEC-08, SEC-10, SEC-13, SEC-15, PRIV-03, FEAS-01, FEAS-03, CONS-04, CONS-05.

## 7. Requirements audit

Every normative requirement in [docs/protocols/](../protocols/) and the [security model](../security-model.md), and the component that enforces it. *Unenforceable* means no component can enforce it as written.

| Requirement | Source | Enforced by | Verdict |
|---|---|---|---|
| Module checks EK, CRS and parameters against BBSC hashes before encrypting | ballot submission §1 | Encryption module | Only against host-supplied hashes → SEC-01 |
| Client keeps `payload_hash` until inclusion | ballot submission §1 | Client | OK |
| SAC / PSC / BBSC checks | ballot submission §2.2 | Contracts | OK; role check only in SAC → SEC-14 |
| Core enforces a maximum payload size; BBSC should too | ballot submission §8 | Core, BBSC | OK; impossible for `offchain` → SEC-10 |
| Backend preprocessing of *T* is deterministic | threshold decryption §1 | Backend | Open until backend chosen; see FEAS-03 |
| Core is not a verifier | threshold decryption §3, security model §3 | DB check on operator address | **Unenforceable** → SEC-04 |
| BBSC accepts no partials before *k* attestations | threshold decryption §3 | BBSC | OK on chain; partials can still be made off chain → SEC-03 |
| Decryption module checks the window on chain | threshold decryption §3, security model §3 | Decryption module | **Unenforceable as written** (host-supplied data) → SEC-03 |
| No coalition below *t* learns the DSK | key generation §2 | Backend | Backend-dependent; may not hold → SEC-07, CONS-05 |
| No single party knows the CRS trapdoor | key generation §2 | Backend / ceremony | Not met by `insecure-dev` (accepted for dev); production ❓ |
| Public outputs derivable from the transcript; parties check | key generation §2, §5 | Each party | Parties only; `verify` doesn't re-check → SEC-12 |
| The full DSK never exists | key generation §2 | Backend | Violated by `insecure-dev` by design (dev only) |
| Point-to-point DKG payloads are encrypted | key generation §4 | DKG module | OK |
| Parties check messages against on-chain hashes | key generation §4 | DKG module | Against host-supplied hashes → SEC-03 |
| `insecure-dev` compiled out of production; `verify` flags it | key generation §7 | Build, CLI | Self-built Core not covered; `backend_id` self-declared → SEC-12 |
| Safe serialization with size limits and conformance | data formats §2, security model §3 | Core, CLI | OK; WASM modules also parse untrusted *T* and DKG messages but aren't named → extend |
| No raw `bincode` for new data | data formats §2 | Code review | OK |
| Consumers check `keccak256(bytes) == hash` | data formats §4 | All | OK |
| *t* ≥ 2; Core holds at most one share | security model §3 | DB check, Core validation | *t* ≤ *n* after exclusion unchecked → SEC-08 |
| Proofs bound to chain ID, BBSC and credential | security model §3 | Client, Core verification | OK |
| No individual ballot is ever decrypted | security model §3 | Attestation gate | **Breakable** → SEC-01, SEC-02, SEC-03 |
| Core's share encrypted at rest and destroyed at the end | security model §3 | Core | Backups defeat destruction → SEC-13 |
| BBSC stores the type ID and `params_hash`; clients check | ballot types §1 | BBSC, clients | OK (host caveat SEC-01) |
| `encode` produces the declared shape | ballot types §1 | Core conformance check | OK |
| Module runs `validate` before encrypting | ballot types §1 | `encrypt_ballot` | OK; third-party clients → UX-05 |
| `Valid` and the tally are deterministic | ballot types §1 | Protocol crate | Needs a canonical computation → FEAS-03 |
| Entry types make the proof's range guarantee do the work | ballot types §1 | Ballot-type authors | Ranges are block-aligned → CONS-04 |
| Core computes *W* at Starting | ballot types §1.2 | Core | Nobody checks it → SEC-11 |
| A credential is registered for one participant only | eligibility §1 | Core | OK |
| Authorities use an SPK | eligibility §1 | Core | OK |
| Core verifies the PoP | eligibility §2 | Core | OK; PoP proves possession, not identity → SEC-05 |
| Rust Merkle root matches OpenZeppelin | eligibility §3 | Test vectors | OK (planned) |

## 8. Checked and fine

These were examined and found sound, so the next reviewer need not repeat them:

- **Ballot copying across credentials:** the proof metadata binds the leaf, and the SAC and BBSC check that the call data carries the signer's leaf.
- **Replay across attempts and chains:** the metadata binds `chain_id` and the BBSC address; `userOpHash` covers chain, EntryPoint and nonce.
- **UserOp collisions in a shared SAC:** a 2D nonce keyed by `H(leaf)`.
- **Merkle second-preimage:** OpenZeppelin double hashing of leaves.
- **SAC drain:** `execute` only reaches registered BBSCs with allowed selectors and never sends value.
- **Cross-election starvation of sponsorship:** per-election budgets inside the PSC.
- **One tally per attempt:** `postTally` is a one-way phase change. Partials verify against that *T*.
- **Boolean and integer ranges:** sanitized during TFHE-rs expansion (see CONS-04 for the width caveat).
- **Cancel after peeking:** `cancel()` is blocked from Stopped onward (but see SEC-06 for `fail()`).
- **Late ballots:** rejected by the BBSC after the end time, even before `close()`.
- **Core cannot decrypt with its own share alone:** P3 holds arithmetically, provided SEC-07 is addressed.
- **Funds control:** a Safe holds the funds, and the operator works within budgets the owners approve.
- **No PII columns** in the DB design. External IDs are opaque.
- **P-256 verification during ERC-4337 validation** is allowed (FEAS-05).
- **Seeded encryption for a future Benaloh challenge** is available (FEAS-07).
- **Overflow formula** for *W* is conservative for all three weighting modes.

## 9. Resolution

Decisions taken with the maintainers: on 2026-10-11 for every Critical, High and Medium finding, and on 2026-10-12 for every Low and Info finding. The ADRs carry the details; anything they mark **Proposed** is still open.

### 9.1 Critical and High findings

| Finding | Decision | Recorded in |
|---|---|---|
| SEC-01, FEAS-02 | Option 1: authorities use a native key-holder agent, register with tokens and compare SPK fingerprints. The voting page stays trusted for each voter's own ballot (security model T21) | [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent) (supersedes former ADR-0017) |
| SEC-02, PRIV-02 | Option 1: verifiers re-verify every ballot that can affect the count; no decryption below `min_counted` | [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) |
| SEC-03 | Option 3: no-chain mode for development and tests only; key holders and verifiers choose their RPC. Verifier-signed attestations not adopted for now | [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) |
| SEC-04 | Option 1: authorities approve the verifier set in DKG round 0; *k* ≥ 2 | [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) |
| SEC-05 | Option 1: authenticated replacement, registration statistics, `token_only` elections, honest T6 | [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) |
| SEC-06 | Option 1: Core posts its partial first; results posted by anyone with *k* verifier attestations; `fail()` only for missing partials | [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results) |
| SEC-07 | Option 3: open question until the backend is chosen | ❓ in [key generation §8](../protocols/key-generation.md#8-open-questions) and the security model (T28) |
| CONS-01 | Option 1: a DKG abort ends the attempt (`abort()`, Locked → Failed) | [BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions) |
| UX-01 | Option 2: registration stays before Starting; clients prompt early | [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) |
| FEAS-01 | Option 3: decide at launch | ❓ in [key generation §8](../protocols/key-generation.md#8-open-questions) and CLAUDE.md |
| SEC-08 | Option 2: authorities excluded only with the Interface's explicit confirmation | [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) |
| SEC-09, CONS-03 | Option 1: per-credential cap, newest-first verification, Stopped deadline | [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) |

### 9.2 Medium findings

The Medium round came after the decisions in §9.1, which changed two recommendations. SEC-10 option 1 mattered more, because [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) makes every verifier fetch every ballot. For PRIV-03, a new passkey per election replaced the derived key as the recommendation, because a derived key in page memory would let a malicious page re-vote silently (T21).

| Finding | Decision | Recorded in |
|---|---|---|
| SEC-10 | Option 1: ballot bytes always on chain; IPFS only for large public objects, checked for availability before use | [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) |
| SEC-11 | Option 1: verifiers, agents and `verify` recompute the minimum tally width | [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) |
| SEC-12 | Option 1: signed release manifest of reproducible builds; `verify` re-checks the DKG transcript | [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) |
| SEC-13 | Option 2: Core's share excluded from DB backups; "no everlasting privacy" stated | [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share) |
| PRIV-01 | Option 2: limit documented, plus research on coercion-resistant credentials | [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) |
| PRIV-03 | Option 3: document the linkability; a passkey per election is allowed, not required | [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) |
| UX-03 | Option 3: document the late-rejection risk | [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) |
| UX-02 | Option 4, leave as is: a DKG dropout fails the attempt; documented | [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) |
| UX-04, FEAS-04 | Option 1 each: device and verifier targets, ballot-size limits and the `ZkComputeLoad` choice set by benchmarks; hosting requirements published | [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) |
| FEAS-03 | Option 3: research first | ❓ in [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework), [threshold decryption §6](../protocols/threshold-decryption.md#6-open-questions) and src/Design.md §13 |

### 9.3 Low and Info findings

Before deciding, each Low and Info finding was re-checked against the decisions then recorded as ADRs 0032–0048 (now in the [base architecture](../adr/Base_Architecture.md)). The earlier decisions changed several of them:

- **Worse or wider:**
  - SEC-14: [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results) makes the BBSC count partials, which needs per-party attribution. It now rates Medium.
  - SEC-17: [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results) and [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule) added deadlines, so whoever controls inclusion can hold back authority partials after seeing them and force a re-run.
  - UX-08: the decisions now in [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility), [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle), [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) and [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) added organizer steps. It now rates Medium.
  - CONS-04: [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)'s width check relies on `Valid` bounding every entry.
- **New conflict:** [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) set the PSC's per-leaf limit equal to the ballot cap for every leaf, which would stall an authority's DKG messages (recorded with CONS-02).
- **Smaller:**
  - SEC-15: [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) verifiers catch a flipped flag.
  - PRIV-06: since [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability), voters no longer upload to IPFS.
  - UX-05: [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) rules out modules that differ from Core's.
  - UX-06: T21 already covers the page.
- **Mostly resolved:** CONS-06 and CONS-07 were fixed with the edits for §9.1 and §9.2. Only the remainders were done in this round.

| Finding | Decision | Recorded in |
|---|---|---|
| SEC-14 | Option 1: authority calls carry the leaf; one partial per party; no ballots from party-list leaves | [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) |
| SEC-15 | Option 1: write-once statuses (`pending` → `verified` \| `rejected` \| `skipped` with witness); "counted" and "superseded" derived | [BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap) |
| SEC-16 | Option 1: `reg_msg` includes the attempt number | [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) |
| SEC-17 | Option 2 for permissioned chains (labelled, no guarantee against the operator), plus option 1's rules for public chains: key holders and verifiers submit through routes they choose; deadlines exceed the forced-inclusion delay; new threat T32 | [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) |
| SEC-18, CONS-02 | Option 1: the PSC reads BBSC state during validation; per-role allowances (voters up to the cap, authorities up to their DKG messages plus one partial); T12 rewritten | [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) |
| UX-09 | Option 1: one deadline schedule now; default values set by benchmarks | [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule) |
| UX-08 | Option 1, extended: a readiness report in Core-API, the fee estimate throughout Ready, and an organizer guide once the values are known | [BA-17](../adr/Base_Architecture.md#ba-17-readiness-report) |
| PRIV-04 | Option 1: published client obligations; mapping retention includes backups (effective retention = period + backup retention) | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle), [client obligations](../protocols/client-obligations.md) |
| UX-07 | Option 1 as a recommendation: T9 states the limit; clients should offer two bundlers | [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) |
| PRIV-05, PRIV-06, PRIV-07 | Option 1 each: limits stated, with guidance (weight buckets, no IP logging, fresh self-pay address) | [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) |
| FEAS-06 | Option 1: verifiers pin what they check; Core-API archives each attempt | [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) |
| FEAS-07 | [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)'s follow-up closed | [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) |
| UX-05 | Option 3: documented only; `report_invalid` keeps no default | [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework), [client obligations §2](../protocols/client-obligations.md#2-ballot-validation) |
| UX-06 | Option 1: the client shows a receipt; docs say the check uses the page's RPC; `rayshomar-cli check-ballot` | [ballot submission §5](../protocols/ballot-submission.md#5-verification-and-inclusion), [client obligations §5](../protocols/client-obligations.md#5-receipts-and-inclusion) |
| FEAS-05 | Option 2: listed as an open question, checked before v1 | ❓ in [contracts/Design.md §10](../../contracts/Design.md#10-open-questions) |
| CONS-04 | Fix applied: block-aligned widths; `Valid` always checks the declared maximum; sanitizing expansion required | [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework) |
| CONS-05 | Fix applied: "MUST NOT be able to learn"; DSKᵢ in the key-holder agent | [key generation §2](../protocols/key-generation.md#2-outputs) |
| CONS-06 | Fix applied: the "Finishing → Failed" edge now reads "deadline missed" | [overview §8](../overview.md#8-election-life-cycle) |
| CONS-07 | Remaining statements updated: T9, T12, T13, the chain rows of §2 | [security model](../security-model.md) |
| CONS-08 | Fix applied: deadline columns, `params_hash`, `zk_compute_load`, `backend_id` on the attempt, `registrations_reset` default; one person may be voter and authority (two rows, separate credentials) | [db/Design.md §4](../../db/Design.md#4-tables), [eligibility §1](../protocols/eligibility.md#1-credentials) |
| CONS-09 | Fix applied: glossary entries added | [overview §12.3](../overview.md#123-terms) |

No finding of this report is left without a decision. The remaining open items are values and formats marked ❓ or **Proposed** in the ADRs.

## 10. Sources

- TFHE-rs 1.8.1 source (crates.io), used for lead 5.1.4, CONS-04, FEAS-01, FEAS-03 and FEAS-07:
  - `README.md` (FAQ on the patent license); also on [GitHub](https://github.com/zama-ai/tfhe-rs);
  - `src/integer/ciphertext/compact_list.rs` (sanitizing LUTs: booleans to 0/1, integers carry-free);
  - `src/high_level_api/compact_list.rs` (expansion modes; `build_with_proof_packed_seeded`);
  - `src/js_on_wasm_api/js_high_level_api/client/integers.rs` (seeded proven lists in JS);
  - `src/shortint/server_key/mod.rs` (`set_deterministic_pbs_execution`: classic PBS deterministic, multi-bit optional).
- Zama, [Introducing Zama's Threshold Key Management System](https://www.zama.org/post/introducing-zama-threshold-key-management-system-tkms): t < n/3 for fewer than about 18 parties; key generation is the most expensive part; a gRPC service.
- Zama, [Threshold KMS product page](https://www.zama.ai/products-and-services/fhe-threshold-key-management-system): license tiers.
- [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562): OP-011, OP-062, STO-031 to STO-033, UREP-010, SREP-040.
- Ethereum Foundation, [Fusaka mainnet announcement](https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement) (EIP-7951).
- [RIP-7212](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md); [OP Stack precompiles](https://specs.optimism.io/protocol/precompiles.html).
