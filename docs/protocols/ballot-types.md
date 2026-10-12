# Ballot Types

> **Status:** 📐 Designed · **Scope:** encoding, validity and tally of ballots; shared by WASM modules, Core-API and the CLI · **Last updated:** 2026-10-12
>
> Decisions: [ADR-0004](../adr/0004-homomorphic-ballot-sanitization.md) (sanitization), [ADR-0007](../adr/0007-extensible-ballot-type-registry.md) (registry), [ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md) (invalid count), [ADR-0025](../adr/0025-v1-ballot-feature-scope.md) (v1 scope), [ADR-0043](../adr/0043-everyone-checks-tally-width.md) (tally width checks), [ADR-0048](../adr/0048-performance-targets-before-v1.md) (size limits), [ADR-0056](../adr/0056-accepted-v1-privacy-limits.md) (public weights). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

A **ballot type** defines how a voter's choices become an encrypted ballot, what makes a ballot valid, and how ballots add up to a result. Rayshomar intends to support every standard ballot type eventually. This document defines the framework every type follows and the initial catalog.

---

## 1. The ballot-type framework

Every ballot type is a module in the shared `protocol` crate (**Proposed** location; see [wasm/Design.md](../../wasm/Design.md)) and provides:

| Element | Signature (conceptual) | Runs in |
|---|---|---|
| **Identifier** | `id`, e.g. `multi_choice/v1` | — |
| **Parameters** | JSON object validated against the type's schema; canonical encoding hashed as `params_hash` | Interface → Core-API → BBSC |
| **Encoding** | `encode(params, choices) → [m₀ … m_{L−1}]` with a declared FHE type per entry | Encryption module (WASM/CLI) |
| **Client-side validation** | `validate(params, choices) → Ok / Err` on plaintext | Encryption module |
| **Validity predicate** | `Valid(params, weight, ct) → FheBool` evaluated homomorphically | Core-API (and any verifier) |
| **Sanitization** | `ct' = Valid(…) · ct` (via `select`) | Core-API |
| **Tally** | `T = Σ ct'` element-wise, after widening and optional weighting | Core-API |
| **Result decoding** | `decode(params, plaintext T) → result JSON` | Core-API, CLI |

Requirements:
- The BBSC MUST store the ballot type `id` and the `params_hash`. Every client MUST check them before encoding.
- `encode` MUST produce exactly the number and types of entries the type declares for the given parameters. Core-API rejects any other shape during proof verification ([ballot submission](ballot-submission.md)).
- The encryption module MUST run `validate` before encrypting. Sanitization silently zeroes invalid ballots ([ADR-0004](../adr/0004-homomorphic-ballot-sanitization.md)), so honest mistakes have to be caught on the client. Nobody tells the voter that a ballot was zeroed. A third-party client that validates or encodes differently can therefore lose votes unnoticed, so clients MUST use this crate's `validate` and `encode` ([client obligations §2](client-obligations.md#2-ballot-validation)). With `report_invalid`, a rise in zeroed ballots at least shows in the result (§1.4).
- `Valid` and the tally MUST be deterministic functions of the public inputs: parameters, the voter's weight from the eligibility leaf, the ciphertexts and the EvK. That way anyone can recompute the cipher tally. ❓ Verifiers compare tallies by hash, so the computation must also be bit-identical across machines; whether TFHE-rs guarantees that across CPU types and backends is open ([review FEAS-03](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact)).
- Types MUST choose entry types so the ZK proof's range guarantee does as much work as possible. For example, 0/1 entries are encrypted as `FheBool`, so the proof alone ensures each is 0 or 1 and `Valid` only checks sums.
- **Integer entries are block-aligned.** TFHE-rs encrypts an integer as blocks of `message_modulus` values each, for example 2 bits per block with `MESSAGE_2_CARRY_2` parameters. Expanding a proven list forces each boolean block to 0 or 1 and each integer block to be carry-free, so a block holds a value in `[0, message_modulus)`. An integer entry of *b* blocks can therefore hold any value up to `message_modulus^b − 1`, not just up to the type's declared maximum ([review CONS-04](../reviews/2026-10-11-security-ux-review.md#cons-04-integer-entry-ranges-are-block-aligned)). Hence:
  - entry widths are whole blocks: `FheUint<k>` below means the smallest block-aligned width with at least *k* bits;
  - `Valid` MUST always check the declared upper bound of every integer entry, so a malicious client cannot give a higher value;
  - Core-API and verifiers MUST expand ballots in the sanitizing mode, with the casting key from the EvK. The mode without casting skips the block checks.

  These rules also make `value_max` a true bound for the tally-width check (§1.2).

### 1.1 From ballot to tally

```mermaid
flowchart LR
    C["choices<br/>(plaintext)"] -- "validate + encode" --> M["m₀ … m_{L−1}"]
    M -- "encrypt + ZK proof" --> CT["ct (proven list)"]
    CT -- "verify proof, expand" --> E["entries"]
    E -- "Valid(…) → v" --> S["ct' = v · ct"]
    S -- "widen, weight, add" --> T["cipher tally T"]
    T -- "threshold decryption" --> P["plaintext T"]
    P -- "decode" --> R["result"]
```

### 1.2 Widening and overflow

Entries are encrypted with the smallest types possible: small ballots and cheap proofs. Before adding, Core-API casts each sanitized entry to the **tally type** `FheUint<W>`. Each type defines `W` so the tally cannot overflow:

```
W ≥ ⌈log₂(N_max · weight_max · value_max + 1)⌉
```

`N_max` is the number of eligible credentials, `weight_max` is the largest weight (1 when unweighted) and `value_max` is the largest value an entry can take. Core-API MUST compute `W` at Starting and record it in the BBSC configuration. Verifiers, key-holder agents and `rayshomar-cli verify` MUST compute the minimum `W` themselves, with `N_max` and `weight_max` taken from the published leaf list, and MUST refuse a smaller recorded `W` ([ADR-0043](../adr/0043-everyone-checks-tally-width.md)). Every type MUST therefore define `value_max` exactly.

### 1.3 Weighting

Every type accepts a `weighting` parameter. The voter's weight `w` comes from their eligibility leaf ([eligibility](eligibility.md)), so it is public and authenticated. The published leaf list therefore reveals each credential's weight, for example a shareholder's holding. The Interface MAY round weights into buckets before sending them to Core-API, trading precision for privacy; nothing else changes ([ADR-0056](../adr/0056-accepted-v1-privacy-limits.md)).

| `weighting` | Meaning | Effect |
|---|---|---|
| `none` | One person, one vote (default) | `T += ct'` |
| `scale` | The ballot counts *w* times (e.g. shareholder votes) | `T += w · ct'`, a plaintext-scalar multiplication |
| `budget` | The voter distributes up to *w* points across candidates (cumulative voting) | `Valid` checks group sums `≤ w`; `T += ct'` |

### 1.4 Invalid-ballot count

Every type accepts a `report_invalid` parameter (configured per election, [ADR-0024](../adr/0024-ballot-rejection-and-invalid-count.md)). When it is `true`, Core-API appends one extra tally entry `Σ (1 − v)` over the counted ballots. The result then states how many ballots sanitization zeroed. This is an aggregate only, so no individual ballot is revealed as invalid.

## 2. Catalog

| Type `id` | Common names | Status |
|---|---|---|
| `single_choice/v1` | Plurality, first-past-the-post, yes/no referendum | 📐 |
| `multi_choice/v1` | Approval, k-of-n, grouped choices (legacy type 0) | 📐 |
| `multi_choice/v1` + `weighting: budget` | Cumulative / share distribution (legacy type 1) | 📐 |
| `score/v1` | Score / range voting | 📐 |
| `ranked/v1` (positional) | Borda count and other positional methods | 📐 |
| `ranked/v1` (elimination) | IRV / STV, Condorcet methods | Deferred after v1 ([ADR-0025](../adr/0025-v1-ballot-feature-scope.md)) |

### 2.1 `single_choice/v1`
- **Parameters:** `candidates` (count *n*), `allow_blank` (bool), `weighting`.
- **Encoding:** a one-hot vector of *n* `FheBool`s; `m_i = 1` for the chosen candidate.
- **Validity:** `Σ m_i = 1`, or `Σ m_i ≤ 1` when `allow_blank`.
- **Tally:** element-wise sum. **Result:** count per candidate (and blanks = counted ballots − Σ counts when `allow_blank`).
- A yes/no referendum is `single_choice` with two candidates; adding `abstain` makes three.
- *Alternative considered:* encoding the choice as one index (`FheUint`) gives smaller ballots, but turning it into per-candidate counts needs *n* homomorphic equality tests per ballot. One-hot is cheaper overall.

### 2.2 `multi_choice/v1`
- **Parameters:** `groups: [{ candidates: n_g, min: a_g, max: b_g }]`, `weighting`.
- **Encoding:** for `weighting ≠ budget`, one `FheBool` per candidate, groups concatenated in order. For `budget`, one `FheUint<k>` per candidate, with `k` the smallest block-aligned width holding `weight_max` (§1).
- **Validity:** for every group *g*, `a_g ≤ Σ_{i∈g} m_i ≤ b_g`. With `budget`, the upper bound is `min(b_g, w)`, and every entry is also checked to be at most `w` (§1).
- **Tally:** element-wise sum (scaled by *w* when `scale`). **Result:** count (or points) per candidate per group.
- Approval voting is one group with `min = 0, max = n`. "Choose exactly *k*" is `min = max = k`.
- Legacy mapping: the prototype's `election_type = 0` is this type with `weighting = none`. `election_type = 1` (entries bounded by `share_count`) is `weighting = budget`.

### 2.3 `score/v1`
- **Parameters:** `candidates` *n*, `score_min`, `score_max`, `weighting`.
- **Encoding:** one `FheUint<k>` per candidate, with `k = ⌈log₂(score_max + 1)⌉` rounded up to whole blocks (§1).
- **Validity:** `score_min ≤ m_i ≤ score_max` for every *i*. The upper bound is always checked, because a block-aligned entry can hold values above `score_max` (§1). The lower bound needs a check only when `score_min > 0`.
- **Tally:** element-wise sum. **Result:** total score per candidate. The average is total ÷ counted ballots, and the count of counted ballots is public.

### 2.4 `ranked/v1` (positional)
- **Parameters:** `candidates` *n*, `ranks` *r* (how many positions a voter fills, `r ≤ n`), `require_full` (bool), `points: [p_1 … p_r]` (e.g. Borda: `p_j = n − j`), `weighting`.
- **Encoding:** an *n × r* matrix of `FheBool`; `m_{c,j} = 1` when candidate *c* is ranked at position *j*.
- **Validity:** every row and every column sums to at most 1; with `require_full`, every column sums to exactly 1.
- **Tally:** sum of the matrices. **Result:** points per candidate `Σ_j p_j · T_{c,j}`, computed after decryption. Decrypting the aggregated matrix reveals only how many voters placed each candidate at each rank.

### 2.5 Elimination and pairwise methods

> **Deferred after v1** ([ADR-0025](../adr/0025-v1-ballot-feature-scope.md)).

IRV/STV need rounds of elimination: each round's counts depend on earlier eliminations, so they need either one threshold decryption per round or a much heavier homomorphic circuit. Condorcet methods need a pairwise-preference matrix per ballot. Both are feasible in principle but **not designed yet**. The cheapest next step is the pairwise-matrix encoding: its tally stays additive, so it fits this framework and supports Condorcet methods (not IRV/STV).

## 3. Open questions
- ❓ Maximum supported sizes (candidates, ranks, voters) per type, given proof time on voter devices, on-chain ballot size and sanitization cost. Set by benchmarks before v1 ([ADR-0048](../adr/0048-performance-targets-before-v1.md)).
