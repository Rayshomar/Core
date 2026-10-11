# Threshold Decryption

> **Status:** 📐 Interface designed · protocol: development backend now, production backend to be chosen ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)) · **Scope:** turning the cipher tally into a public result in state `Finishing` · **Last updated:** 2026-10-11
>
> Decisions: [ADR-0005](../adr/0005-pluggable-threshold-key-protocol.md), [ADR-0006](../adr/0006-core-api-holds-one-key-share.md), [ADR-0017](../adr/0017-key-holders-run-in-browser.md) (browser runtime), [ADR-0018](../adr/0018-tally-attestations-before-decryption.md) (tally attestations). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

Only the **cipher tally** is ever decrypted, never an individual ballot. Before decryption may start, independent **verifiers** attest on chain that the posted tally is genuine. Then each key holder contributes a *partial decryption* with a proof that it is correct. Any *t* valid partials combine into the plaintext tally, and anyone can redo the combination.

---

## 1. Interface

| Function | Input | Output | Who runs it |
|---|---|---|---|
| `partial_decrypt` | DSKᵢ, cipher tally `T`, `session_id` | share `dᵢ`, proof `πᵢ` | Each key holder (decryption module in the browser; Core natively) |
| `verify_partial` | VKᵢ, `T`, `dᵢ`, `πᵢ` | valid / invalid | Core-API, any verifier |
| `combine` | ≥ *t* valid `(i, dᵢ)` | plaintext tally vector | Core-API, any verifier |

Any backend-specific preprocessing of `T` (for example, preparing ciphertexts so noise flooding is possible) is part of the backend and MUST be deterministic and publicly recomputable.

## 2. Flow

```mermaid
sequenceDiagram
    participant C as Core-API
    participant B as BBSC
    participant VF as Verifiers (CLI, native)
    participant K as Key holder i (browser)
    C->>B: postTally(counted list, T as data or hash + URI)
    VF->>B: read counted ballots, EvK reference, T
    VF->>VF: recompute sanitized tally, compare with T
    VF->>B: attestTally(tally_hash)
    B->>B: k attestations reached → decryption window open
    K->>B: read T, check hash and open window for this tally_hash
    K->>K: partial_decrypt(DSK_i, T) → d_i, π_i
    K->>B: postPartialDecryption(d_i, π_i) via SAC/PSC
    C->>B: own partial (operator key)
    C->>C: verify_partial for each posted partial
    C->>B: postPartialVerification(i, valid/invalid)
    C->>C: combine ≥ t valid partials, decode by ballot type
    C->>B: postResult(result, result_hash) → Finished
```

1. **Cipher tally.** Core-API computes `T` by sanitizing and summing the counted ballots ([ballot types](ballot-types.md)), adding the invalid-ballot count entry if the election enables `report_invalid` ([ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md)). It publishes `T` under the storage strategy, with its hash and the list of counted ballot indices on the BBSC.
2. **Attestations** (§3). Verifiers recompute `T` and attest. After *k* attestations for the posted `tally_hash`, the BBSC opens the decryption window with a deadline.
3. **Partials.** Each key holder fetches `T`, checks its hash and the open window, computes `(dᵢ, πᵢ)` and posts them: authorities through the SAC/PSC path ([ADR-0026](../adr/0026-erc4337-infrastructure.md)), Core with its operator key.
4. **Verification.** Core-API runs `verify_partial` on every posted partial and records the result on the BBSC. Invalid partials are ignored.
5. **Combine.** With at least *t* valid partials, Core-API combines them, decodes the result per ballot type, and posts the result on the BBSC. The attempt becomes `Finished`.
6. **Failure.** If the attestations or *t* valid partials are missing at their deadlines, Core-API marks the attempt `Failed` ([ADR-0022](../adr/0022-transition-permissions.md)).

## 3. Tally attestations

A threshold decryption service can be misused as a **decryption oracle**. If the coordinator posted an individual ballot (or a "tally" of a single ballot) as `T`, honest key holders would decrypt that voter's choices ([security model T18](../security-model.md#4-threats-and-mitigations)). Core-API is the coordinator *and* holds a share. Key holders run in the browser ([ADR-0017](../adr/0017-key-holders-run-in-browser.md)), which cannot recompute an FHE tally. So the check is delegated to **verifiers** and enforced on chain:

- The election configuration names a **verifier set** (addresses) and **k ≥ 1**. The Interface chooses them. Core-API MUST NOT be a verifier. For high-stakes elections, *k ≥ 2* independent verifiers SHOULD be used.
- A verifier runs `rayshomar-cli verify-tally`: it rebuilds the counted list from the BBSC (verified ballots only, one per leaf per the re-voting policy), recomputes sanitization and the sum with the EvK, and compares the hash with `T`. Only on a match does it post `attestTally(tally_hash)`.
- The BBSC MUST NOT accept partial decryptions until *k* distinct verifiers have attested to the currently posted `tally_hash`.
- The decryption module MUST check on chain that the window is open for exactly the `T` it is about to decrypt, and that `T`'s shape matches the ballot type (number of entries, tally width). Otherwise it refuses.
- If all *k* attesting verifiers collude with Core, the protection fails ([security model T19](../security-model.md#4-threats-and-mitigations)). Anyone can recompute the tally later and detect it.

## 4. Public verification
Using only the BBSC (and referenced IPFS data), anyone can:
1. recompute `T` from the counted ballots and the EvK;
2. check the attestations;
3. run `verify_partial` on every posted partial;
4. run `combine` on any *t* valid partials and decode the result;
5. compare with the posted result.

`rayshomar-cli verify` performs all five steps.

## 5. Open questions
- ❓ Production backend, share format and proof system for `πᵢ` (it must be publicly verifiable): chosen with the backend ([ADR-0016](../adr/0016-develop-on-insecure-dev-backend.md)).
- ❓ Robustness: tolerating malicious partials beyond simply discarding them.
- ❓ How verifiers submit their attestations (**Proposed:** their own accounts) and the attestation deadline.
