# Threshold Decryption

> **Status:** 🚧 Native development interface, no-chain Finishing and BBSC gates implemented · production backend to be chosen ([BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend)) · **Scope:** turning the cipher tally into a public result in state `Finishing` · **Last updated:** 2027-01-01
>
> Decisions: [BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend) (interface), [BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share) (Core holds one share), [BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent) (key-holder agent), [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) (chain data, independent submission), [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) (pinning), [BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) (partials per party), [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule) (deadlines), [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) (verifier set), [BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations) (tally attestations, re-verification, minimum counted set), [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results) (Core first, attested results), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) (*q* = 1 with `insecure-dev`), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md) (verifier attestations, `invalid_partials`), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md) (disagreement reports deferred). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `TD-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

Only the **cipher tally** is ever decrypted, never an individual ballot. Before decryption may start, independent **verifiers** re-verify the ballots and attest on chain that the posted tally is genuine. Then each key holder contributes a *partial decryption* with a proof that it is correct, Core-API first. The verifiers check the partials, combine them and attest the result, which anyone can then post and anyone can redo.

---

## 1. Interface

> **Status:** 🚧 The [shared decryption interface](../../wasm/decryption/src/lib.rs) exposes backend-neutral tally and partial data. The [development backend](../../wasm/decryption/src/insecure_dev.rs) implements all three operations and exercises them in an in-process encrypted tally conformance test ([TD-01], [TD-10], [DF-01], [DF-02]). Core-API uses this interface in the [no-chain Finishing worker](../../src/workers/finishing/decryption.rs). The [native agent](../../cli/src/agent.rs) verifies Core's partial and posts the authority partial. The [CLI verifier](../../cli/src/agent/verifier.rs) checks all partials, combines a threshold of valid ones and compares the decoded result. Production backend evaluation is #68.

| Function | Input | Output | Who runs it |
|---|---|---|---|
| `partial_decrypt` | $\mathrm{DSK}_k$, cipher tally $\mathbf{c}_{\text{tally}}$, `session_id` | share $\delta_k$, proof $\pi_k^{\text{dec}}$ | Each key holder: authorities in their key-holder agent ([BA-08](../adr/Base_Architecture.md#ba-08-native-key-holder-agent)), Core-API natively |
| `verify_partial` | $\mathrm{VK}_k$, $\mathbf{c}_{\text{tally}}$, $\delta_k$, $\pi_k^{\text{dec}}$ | valid / invalid | Verifiers, Core-API, anyone |
| `combine` | ≥ *t* valid $(k, \delta_k)$ | plaintext tally vector | Verifiers, Core-API, anyone |

**[TD-01]** Any backend-specific preprocessing of $\mathbf{c}_{\text{tally}}$ (for example, preparing ciphertexts so noise flooding is possible) is part of the backend and MUST be deterministic and publicly recomputable.

### 1.1 Development proof

`insecure-dev/v1` uses each party's Shamir share as its partial ([ADR-0066](../adr/0066-cryptographic-building-blocks.md) point 3). The party opens its sealed share for the supplied session and checks each cipher tally entry against the recorded TFHE parameters and tally width ([data formats §2](data-formats.md#2-tfhe-objects)). It signs the partial digest defined in [data formats §3](data-formats.md#3-hashing-and-domain-separation) with its DKG credential. Computing the digest requires only the public context and the exact tally bytes in entry order. The backend performs no homomorphic preprocessing.

The proof uses the DKG credential's signature encoding, including WebAuthn assertions ([data formats §3.1](data-formats.md#31-signature-encodings)). It has the same 64 KiB size limit as DKG signatures.

`verify_partial` looks up the session, party, credential and share commitment from the party's approved [verification key](key-generation.md#7-backends), checks the session and party index, recomputes the commitment from the supplied share and verifies the signature. `combine` checks the EK, EvK and CRS hashes, rejects invalid or duplicate partials and interpolates the key from the approved threshold of distinct shares. It authenticates and reads the encrypted client key with a size limit and compute parameter checks, then decrypts the bounded, conformant entries. The caller supplies the approved session, threshold and outputs and checks the attestation gate before requesting a partial (§§2–3). Publishing a threshold of development shares exposes the full key ([key generation §7](key-generation.md#7-backends)).

## 2. Flow

> **Status:** 🚧 Core-API publishes the canonical cipher tally and separate counted-list commitment on the no-chain board for unweighted `single_choice/v1` under `single` ([DF-25], [TD-16]). This includes the configured trivial zeros and empty list when no ballot is counted. Core posts its partial after the attestation gate, verifies posted partials and publishes the locally decoded result when its hash has a verifier quorum. The scheduler reconciles third-party results and applies the board-derived deadlines ([TD-17], [SM-08]). [Finishing worker](../../src/workers/finishing.rs)

```mermaid
sequenceDiagram
    participant C as Core-API
    participant B as BBSC
    participant VF as Verifiers (CLI, native)
    participant K as Key holder k (agent)
    C->>B: postTally(counted list, c_tally as data or hash + URI)
    VF->>B: read all ballots, EvK reference, counted list, c_tally
    VF->>VF: re-verify ballot proofs, rebuild counted list, recompute c_tally
    VF->>B: attestTally(tally_hash)
    B->>B: q attestations and at least min_counted ballots, window open
    C->>B: own partial (operator key, first)
    K->>B: read c_tally and window state through own RPC
    K->>K: check hash, window, approved verifiers, min_counted
    K->>K: partial_decrypt(DSK_k, c_tally) → δ_k, π_k^dec
    K->>B: postPartialDecryption(leaf, δ_k, π_k^dec) via SAC/PSC, own bundler
    VF->>VF: verify_partial for each, combine t valid, decode
    VF->>B: attestResult(result_hash)
    C->>B: postResult(result) → Finished (anyone may)
```

1. **Cipher tally.** Core-API computes $\mathbf{c}_{\text{tally}}$ by sanitizing and summing the counted ballots ([ballot types](ballot-types.md)), adding the invalid-ballot count entry if the election enables `report_invalid` ([BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization)). It publishes $\mathbf{c}_{\text{tally}}$ under the storage strategy, with its hash and the list of counted ballot indices on the BBSC.
2. **Tally attestations** (§3). Verifiers re-verify, recompute and attest. After *q* attestations for the posted `tally_hash`, and only if the counted list has at least `min_counted` entries, the BBSC opens the decryption window with a deadline.
3. **Partials.** Core-API posts its own partial first, with its operator key. Then each authority's agent fetches $\mathbf{c}_{\text{tally}}$, checks its hash and the open window, computes `$(\delta_k, \pi_k^{\text{dec}})$` and posts them through the SAC/PSC path ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)), with its leaf, through a bundler its operator chooses ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
4. **Result** (§4). Verifiers run `verify_partial` on every posted partial, combine *t* valid ones, decode the result per ballot type and attest it. Once *q* result attestations exist, anyone may post the result, and the attempt becomes `Finished`. Core-API also verifies partials and may record its findings (`postPartialVerification`), but they are informational.
5. **Failure.** Core-API fails the attempt after the attestation deadline if the tally falls short of *q* attestations or the counted list falls below `min_counted`, after the decryption deadline if fewer than *t* parties posted partials, or after the result deadline if at least *t* parties posted partials and no result hash has *q* attestations (`invalid_partials`, §4). The deadlines are part of one schedule ([BA-15](../adr/Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule), [BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)).

- **[TD-16]** When the counted list is empty, Core-API MUST post it with a canonical zero tally after verification concludes, through the usual Finishing publication path. It uses the same platform self-test as any other tally ([BT-16]) and the zero-input computation of [ADR-0075](../adr/0075-fix-finishing-wire-formats-and-empty-tally.md).
- **[TD-17]** For a posted count below the positive `min_counted`, the board MUST keep decryption closed regardless of the tally attestation count and MUST allow failure with `attestation_timeout` only after the attestation deadline. `DbBoard` and its scheduler already implement this rule for a posted tally. The [BBSC](../../contracts/src/BulletinBoard.sol) enforces the same rule.

The shared wire layouts for the tally, partials and result are in [Data Formats §2.1](data-formats.md#21-finishing-payloads).

## 3. Tally attestations

> **Status:** 🚧 `DbBoard` authenticates tally attestations from the configured verifier set and opens the decryption window at the *q*-th distinct attestation of the posted tally if the length of the verified, committed counted list reaches `min_counted` ([TD-04], [TD-05], [TD-15]). Before opening custody, Core also checks the signed approvals for the exact tally and its bound count, then reads the canonical payload against the approved session, shape, TFHE parameters and width ([DF-25], [SM-05]). The [BBSC](../../contracts/src/interfaces/IFinishing.sol) enforces the same gate using approved sender addresses. The [agent](../../cli/src/agent/history.rs) replays the signed no-chain window and checks the approved publication and tally before releasing a partial. The CLI independently rebuilds the list and tally before submitting a signed [attestation](../../src/http/agent.rs).

A threshold decryption service can be misused as a **decryption oracle**. If the coordinator posted an individual ballot (or a "tally" of a single ballot) as $\mathbf{c}_{\text{tally}}$, honest key holders would decrypt that voter's choices ([security model T18](../security-model.md#4-threats-and-mitigations)). Core-API is the coordinator *and* holds a share, and it also posts the verification flags that decide which ballots are counted (T22). So the check is delegated to **verifiers** and enforced on chain:

- **Verifier set.** The Interface proposes the verifier set (addresses), *q* and `min_counted`. They are DKG session parameters, and every authority approves them in DKG round 0 ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [key generation §1](key-generation.md#1-parties-and-parameters)). **[TD-02]** *q* MUST be at least 2; *q* = 1 is allowed only with the `insecure-dev` backend ([ADR-0066](../adr/0066-cryptographic-building-blocks.md)). **[TD-03]** Core-API MUST NOT be a verifier. 🚧 Core-API checks both on every election create and edit, comparing addresses as bytes. The one-verifier exception requires explicit runtime backend selection, checked on create and edit and again before Starting freezes the configuration. The [BBSC](../../contracts/src/BulletinBoard.sol) enforces both requirements when freezing its configuration. [Configuration guards](../../src/elections/guards.rs) · [Lifecycle](../../src/elections/transitions.rs)
- **What a verifier checks.** A verifier runs `rayshomar-cli attest-tally`, which ([BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)):
  1. fetches the attempt's ballots and re-verifies the proof of every ballot that can affect the counted list: under `single`, every ballot of each leaf; under `last_counts`, each leaf's ballots from newest to oldest until the first valid one;
  2. derives the counted list from its own results and the re-voting policy, without relying on Core's flags;
  3. computes the minimum tally width from the published leaf list and the ballot parameters, and refuses if the recorded width is smaller ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width));
  4. recomputes sanitization and the sum with the EvK, in the canonical computation of [ballot types §1.5](ballot-types.md#15-canonical-computation), on a platform of [§1.6](ballot-types.md#16-tally-platforms) ([ADR-0071](../adr/0071-canonical-tally-computation.md));
  5. posts `attestTally(tally_hash)` only if its counted list and its tally hash both equal the posted ones, as a plain transaction from its own approved address, through an RPC endpoint it chooses and at its own cost ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md));
  6. pins the off-chain objects it fetched ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)).
- Deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)): a verifier that disagrees with a flag publishes a signed report of its own result per ballot index.
- **[TD-15]** The BBSC MUST accept `attestTally` and `attestResult` only from `msg.sender` in the approved verifier set, and count attestations by distinct sender. Verifiers are not sponsored ([ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md)).
- **[TD-04]** The BBSC MUST NOT accept partial decryptions until *q* distinct verifiers of the approved set have attested to the posted `tally_hash`.
- **[TD-05]** The BBSC MUST NOT open the window if the counted list has fewer than `min_counted` entries.
- The key-holder agent MUST check, through an RPC endpoint its operator trusts ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)), that:
  - **[TD-06]** the window is open for exactly the $\mathbf{c}_{\text{tally}}$ it is about to decrypt;
  - **[TD-07]** the attestations come from the verifier set it approved;
  - **[TD-08]** the counted list has at least `min_counted` entries;
  - **[TD-09]** the recorded tally width is at least the minimum computed from the leaf list ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width));
  - **[TD-10]** $\mathbf{c}_{\text{tally}}$'s shape matches the ballot type (number of entries, tally width).

  Otherwise it refuses.
- If all *q* attesting verifiers collude with Core, the protection fails ([security model T19](../security-model.md#4-threats-and-mitigations)). Anyone can recompute the tally later and detect it.

## 4. Result attestation and failure

> **Status:** 🚧 `DbBoard` accepts partials within the decryption window, with Core first, and counts each configured party once ([TD-11], [TD-12], [TD-13]). Core checks each posted partial against its party’s published verification key and records the finding without changing the party count ([DF-26]). The board accepts signed result attestations from the opening of the decryption window through the result deadline. It accepts the result with *q* distinct attestations of one hash and enforces the failure rules ([SM-22], [SM-23]). Core combines the distinct valid partials and matches the decoded result hash to the signed quorum before posting ([DF-27]). The [BBSC](../../contracts/src/interfaces/IFinishing.sol) enforces these posting and failure rules on chain. [Conformance tests](../../contracts/test/BulletinBoardFinishing.t.sol)

Core-API holds one share and could otherwise see the result first and then turn the attempt into a failure ([security model T24](../security-model.md#4-threats-and-mitigations)). So ([BA-23](../adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)):

- **[TD-11]** The BBSC MUST accept authority partials only after Core-API's own partial is recorded.
- Each authority partial carries the authority's leaf. **[TD-12]** The BBSC MUST record at most one partial per party ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
- **[TD-13]** The BBSC MUST count partials by party ([BA-13](../adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)).
- **[TD-14]** The key-holder agent MUST submit its partial through a bundler its operator chooses, with fallbacks, and retry another route if it is not included in time. The decryption deadline exceeds the chain's forced-inclusion delay, so neither Core-API's endpoint nor a sequencer can hold a partial back past it after seeing it ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [security model T32](../security-model.md#4-threats-and-mitigations)). On a permissioned chain, the chain operator still can; such elections are labelled.
- Verifiers run `verify_partial` on every posted partial, `combine` *t* valid ones, decode the result and post `attestResult(result_hash)`.
- Once *q* distinct verifiers of the approved set have attested the same `result_hash`, **anyone** MAY call `postResult(result)`. The BBSC checks the hash and moves to `Finished`.
- After the decryption deadline, `fail()` is allowed only if fewer than *t* partials were posted. If *t* or more were posted but no result reaches *q* attestations, because too many partials are invalid, `fail()` becomes allowed when the result window ends, with reason `invalid_partials` ([SM-23], [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md)).

## 5. Public verification

> **Status:** 🚧 [Signed no-chain audit](../../tests/dkg_suite/verifier.rs) implemented. EVM access and pinning follow in #55 and #56.

Using only the BBSC (and referenced IPFS data), anyone can:
1. re-verify the ballot proofs, rebuild the counted list and check the tally width;
2. recompute $\mathbf{c}_{\text{tally}}$ from the counted ballots and the EvK;
3. check the tally and result attestations;
4. run `verify_partial` on every posted partial;
5. run `combine` on any *t* valid partials and decode the result;
6. compare with the posted result.

`rayshomar-cli verify` performs all six steps.

## 6. Open questions
- ❓ Production backend, share format and proof system for $\pi_k^{\text{dec}}$ (it must be publicly verifiable): chosen with the backend ([BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend)).
- ❓ Robustness: tolerating malicious partials beyond simply discarding them.
- ❓ The default lengths of the attestation, decryption and result windows, set by benchmarks ([BA-16](../adr/Base_Architecture.md#ba-16-deadline-schedule)).
- ❓ The protocol-wide floor for `min_counted` ([BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)).
- Bit-identical tallies ([review FEAS-03](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact)): decided by [ADR-0071](../adr/0071-canonical-tally-computation.md). The canonical computation is expected to match only on the listed platforms ([ballot types §1.6](ballot-types.md#16-tally-platforms)), today x86-64-v2-AES. ❓ If a platform that must be supported cannot match, FEAS-03 options 2 and 3 are left to the owner. Untested: aarch64, AVX2 and AVX-512 hosts with SIMD on, GPU.
