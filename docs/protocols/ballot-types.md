# Ballot Types

> **Status:** 🚧 Partly implemented: the framework and `single_choice/v1` are in [`protocol::ballot`](../../protocol/src/ballot.rs) (rustdoc: `cargo doc -p protocol --features server`): parameter bytes and `params_hash` ([BT-14]), `encode`, `validate`, `value_max`, the shape, the minimum `W` ([BT-10], [BT-11]), `Valid`, sanitization, widening, the canonical tally `tally/v1` with its reference digests ([BT-06], [BT-15], §1.5) and `decode`. Core-API publishes the canonical no-chain tally for `single` with the platform and reference checks ([BT-15]–[BT-17]). Other types, weighting and nonempty `report_invalid` tallies are tracked in #58. The [agent](../../cli/src/agent.rs) and [verifier](../../cli/src/agent/verifier.rs) recompute the minimum width from the committed leaf list. · **Scope:** encoding, validity and tally of ballots; shared by WASM modules, Core-API and the CLI · **Last updated:** 2027-01-01
>
> Decisions: [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization) (sanitization, invalid count), [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) (registry, v1 scope, tally width checks), [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) (size limits), [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) (public weights), [ADR-0065](../adr/0065-canonical-encodings.md) (parameter encoding), [ADR-0071](../adr/0071-canonical-tally-computation.md) (canonical computation, platforms). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `BT-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

A **ballot type** defines how a voter's choices become an encrypted ballot, what makes a ballot valid, and how ballots add up to a result. Rayshomar intends to support every standard ballot type eventually. This document defines the framework every type follows and the initial catalog.

---

## 1. The ballot-type framework

> **Status:** 🚧 The [Rust `encryption` crate](../../wasm/encryption/src/lib.rs) checks the type and canonical parameter hash against the election context before encoding, and applies the registry's choice validation for `single_choice/v1` ([BT-02], [BT-04]). No-chain intake and the verifier expand with the EvK's casting key ([BT-09]). The [browser bindings](../../wasm/encryption/src/browser.rs) share this validation and encoding ([BT-05]). Additional types and weighting are #58.

Every ballot type is a module of [`protocol::ballot`](../../protocol/src/ballot.rs) in the shared `protocol` crate (see [wasm/Design.md §8](../../wasm/Design.md#8-building-and-serving)), registered by its `id` in `protocol::ballot::Params`, and provides:

| Element | Signature (conceptual) | Runs in |
|---|---|---|
| **Identifier** | `id`, e.g. `multi_choice/v1` | — |
| **Parameters** | A Solidity-ABI struct per type; the parameter bytes `abi.encode(id, params)` are hashed as `params_hash` ([BT-14]). The API shows them as JSON | Interface → Core-API → BBSC |
| **Encoding** | `encode(params, choices) → [m₀ … m_{L−1}]` with a declared FHE type per entry | Encryption module (WASM/CLI) |
| **Client-side validation** | `validate(params, choices) → Ok / Err` on plaintext | Encryption module |
| **Validity predicate** | `Valid(params, weight, ct) → FheBool` evaluated homomorphically | Core-API (and any verifier) |
| **Sanitization** | `ct' = Valid(…) · ct` (via `select`) | Core-API |
| **Tally** | `c_tally = Σ ct'` element-wise, after widening and optional weighting | Core-API |
| **Result decoding** | `decode(params, v_tally) → result JSON` | Core-API, CLI |

In the notation of the [foundations paper](../foundations.md#model-and-notations) ([overview §12.4](../overview.md#124-notation)): `choices` is voter $V_i$'s ballot $\mathbf{v}_i$, over the candidates $C_1 \dots C_J$; the proven list `ct` is $\mathbf{c}_i$ with its proof $\pi_i$; `c_tally` and `v_tally` are $\mathbf{c}_{\text{tally}}$ and $\mathbf{v}_{\text{tally}}$. The **valid ballot space** $\Omega$ is the set of choices that `Valid` accepts:

$$
\Omega_{w} = \{\, \mathbf{v} : \mathrm{Valid}(\text{params}, w, \mathrm{encode}(\text{params}, \mathbf{v})) = 1 \,\}
$$

It depends on the parameters and, for `weighting = budget`, on the voter's weight $w$. The paper proves $\mathbf{v}_i \in \Omega$ inside the ballot's ZK proof. Here the proof covers only well-formedness, and $\Omega$ is enforced by sanitization ([BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization)).

Requirements:
- **[BT-01]** The BBSC MUST store the ballot type `id` and the `params_hash`. 🚧 The [BBSC](../../contracts/src/BulletinBoard.sol) freezes both in the configuration and exposes them through getters. The ballot submission and verification path follows in #27.
- **[BT-14]** The parameter bytes MUST be `abi.encode(id, params)`, where `params` is the type's Solidity-ABI parameter struct, and `params_hash` MUST be `keccak256` of these bytes ([ADR-0065](../adr/0065-canonical-encodings.md)). The JSON form of the parameters is only the API's view of the struct.
- **[BT-02]** Every client MUST check them before encoding.
- **[BT-03]** `encode` MUST produce exactly the number and types of entries the type declares for the given parameters. Core-API rejects any other shape during proof verification ([ballot submission](ballot-submission.md)).
- **[BT-04]** The encryption module MUST run `validate` before encrypting. Sanitization silently zeroes invalid ballots ([BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization)), so honest mistakes have to be caught on the client. Nobody tells the voter that a ballot was zeroed.
- **[BT-05]** A third-party client that validates or encodes differently can therefore lose votes unnoticed, so clients MUST use this crate's `validate` and `encode` ([client obligations §2](client-obligations.md#2-ballot-validation)). With `report_invalid`, a rise in zeroed ballots at least shows in the result (§1.4).
- **[BT-06]** `Valid` and the tally MUST be deterministic functions of the public inputs: parameters, the voter's weight from the eligibility leaf, the ciphertexts and the EvK. That way anyone can recompute the cipher tally. Verifiers compare tallies by hash, so the computation must also be bit-identical across machines. TFHE-rs does not guarantee that: the FFT plan, the SIMD kernels, the thread count, the order of additions and carry handling all change the bytes. With all of them pinned, two machines agreed ([tally-determinism report](../reviews/2026-10-20-tally-determinism.md), answering [review FEAS-03](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact)). Hence the canonical computation of §1.5, expected to be bit-identical only on the platforms of §1.6 ([ADR-0071](../adr/0071-canonical-tally-computation.md)).
- **[BT-07]** Types MUST choose entry types so the ZK proof's range guarantee does as much work as possible. For example, 0/1 entries are encrypted as `FheBool`, so the proof alone ensures each is 0 or 1 and `Valid` only checks sums.
- **Integer entries are block-aligned.** TFHE-rs encrypts an integer as blocks of `message_modulus` values each, for example 2 bits per block with `MESSAGE_2_CARRY_2` parameters. Expanding a proven list forces each boolean block to 0 or 1 and each integer block to be carry-free, so a block holds a value in `[0, message_modulus)`. An integer entry of *b* blocks can therefore hold any value up to `message_modulus^b − 1`, not just up to the type's declared maximum ([review CONS-04](../reviews/2026-10-11-security-ux-review.md#cons-04-integer-entry-ranges-are-block-aligned)). Hence:
  - entry widths are whole blocks: `FheUint<ℓ>` below means the smallest block-aligned width with at least *ℓ* bits;
  - **[BT-08]** `Valid` MUST always check the declared upper bound of every integer entry, so a malicious client cannot give a higher value;
  - **[BT-09]** Core-API and verifiers MUST expand ballots in the sanitizing mode, with the casting key from the EvK. The mode without casting skips the block checks. 🚧 No-chain intake and the background verifier use [`protocol::fhe::verify_ballot`](../../protocol/src/fhe.rs), which expands only with the EvK's casting key. The canonical tally uses the same expansion code. Core-API and the CLI use it for the no-chain tally.

  These rules also make `value_max` a true bound for the tally-width check (§1.2).

### 1.1 From ballot to tally

```mermaid
flowchart LR
    C["choices<br/>(plaintext)"] -- "validate + encode" --> M["m₀ … m_{L−1}"]
    M -- "encrypt + ZK proof" --> CT["ct (proven list)"]
    CT -- "verify proof, expand" --> E["entries"]
    E -- "Valid(…) → v" --> S["ct' = v · ct"]
    S -- "widen, weight, add" --> T["cipher tally c_tally"]
    T -- "threshold decryption" --> P["plaintext tally v_tally"]
    P -- "decode" --> R["result"]
```

### 1.2 Widening and overflow

Entries are encrypted with the smallest types possible: small ballots and cheap proofs. Before adding, Core-API casts each sanitized entry to the **tally type** `FheUint<W>`. Each type defines `W` so the tally cannot overflow:

```
W ≥ ⌈log₂(N · weight_max · value_max + 1)⌉
```

$N = \lvert\mathcal{V}\rvert$ is the number of voters, i.e. of voter leaves in the eligibility tree, `weight_max` is the largest weight (1 when unweighted) and `value_max` is the largest value an entry can take.

- **[BT-10]** Core-API MUST compute `W` at Starting and record it in the BBSC configuration.

  > **Status:** 🚧 Core-API computes `W` from the voter leaves when it freezes the participants, stores it in `election_attempt.tally_width` and records it as `tallyWidth` in the no-chain board's configuration; a `W` above 64 bits refuses the start ([`registry::freeze`](../../src/registry/freeze.rs), `tests/starting_conformance.rs`). Remaining: the BBSC on an EVM chain (#52).
- **[BT-11]** Verifiers, key-holder agents and `rayshomar-cli verify` MUST compute the minimum `W` themselves, with $N$ and `weight_max` taken from the published leaf list ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).
- **[BT-12]** Verifiers, key-holder agents and `rayshomar-cli verify` MUST refuse a smaller recorded `W` ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).
- **[BT-13]** Every type MUST therefore define `value_max` exactly.

### 1.3 Weighting

Every type accepts a `weighting` parameter. The voter's weight `w` comes from their eligibility leaf ([eligibility](eligibility.md)), so it is public and authenticated. The published leaf list therefore reveals each credential's weight, for example a shareholder's holding. The Interface MAY round weights into buckets before sending them to Core-API, trading precision for privacy; nothing else changes ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).

| `weighting` | Meaning | Effect |
|---|---|---|
| `none` | One person, one vote (default) | `c_tally += ct'` |
| `scale` | The ballot counts *w* times (e.g. shareholder votes) | `c_tally += w · ct'`, a plaintext-scalar multiplication |
| `budget` | The voter distributes up to *w* points across candidates (cumulative voting) | `Valid` checks group sums `≤ w`; `c_tally += ct'` |

### 1.4 Invalid-ballot count

Every type accepts a `report_invalid` parameter (configured per election, [BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization)). When it is `true`, Core-API appends one extra tally entry `Σ (1 − v)` over the counted ballots. The result then states how many ballots sanitization zeroed. This is an aggregate only, so no individual ballot is revealed as invalid.

### 1.5 Canonical computation

> **Status:** 🚧 Core-API uses [`tally_v1`](../../protocol/src/ballot/tally.rs) for unweighted `single_choice/v1` under `single` ([BT-06], [BT-15]). The shared [reference check](../../protocol/src/fhe/reference.rs) recomputes the small `c3_blank_w8` case from [`tally-v1.json`](../../test-vectors/tally-v1.json) before Core publishes or the CLI verifies ([BT-16]). CI recomputes the full file on x86-64-v2-AES in `tally-platform` ([CONTRIBUTING.md](../../CONTRIBUTING.md#ci)). Weighted and nonempty invalid-count tallies follow in #58.

[ADR-0071](../adr/0071-canonical-tally-computation.md): every party computes expansion, `Valid`, sanitization, the invalid-count entry, widening, weighting and the sum in one canonical computation, `tally/v1`, so that tally hashes match ([BT-06]):

| Element | `tally/v1` |
|---|---|
| Library and PBS | TFHE-rs pinned exactly, classic PBS; `set_deterministic_pbs_execution(true)` |
| FFT plan | Pinned to Dif4 (`tfhe/experimental-force_fft_algo_dif4`) |
| Kernels | Scalar: run-time SIMD detection off (a patched pulp); target `x86_64-unknown-linux-gnu` with its default target features |
| Threads | Each TFHE-rs operation in a one-thread rayon pool, so carries always propagate sequentially; parallelism only across independent operations |
| Inside a ballot | A fixed operation sequence per type; sums are left folds in entry order |
| Sum | Per entry, leaves in ascending ballot index of the counted list; a fixed balanced binary tree pairing neighbours, an odd last element moving up unchanged; `add_parallelized` at every node |

- **[BT-15]** Core-API, verifiers and `rayshomar-cli verify` MUST compute the cipher tally in the canonical computation of [ADR-0071](../adr/0071-canonical-tally-computation.md).
- **[BT-16]** Before posting or attesting a tally, Core-API and verifiers MUST recompute a built-in reference vector of that computation and MUST NOT post or attest if its digests differ.

The no-chain Finishing producer handles an empty counted list with the canonical zero tally of [ADR-0075](../adr/0075-fix-finishing-wire-formats-and-empty-tally.md) ([TD-16]). The reference digests for nonempty input retain the computation above.

### 1.6 Tally platforms

> **Status:** 🚧 Core-API enforces the listed Linux x86-64-v2-AES flags before publishing a no-chain tally ([BT-17]). A refusal records the CPU model, whether it is listed and the running build. The CLI reports the platform and requires a passing reference check.

The listed platforms are expected to reproduce the canonical bytes ([ADR-0071](../adr/0071-canonical-tally-computation.md) point 6). Verifiers on other platforms rely on the self-test of [BT-16].

| Platform | Kernels | Checked on |
|---|---|---|
| x86-64-v2-AES CPU model: x86-64 with SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CX16, LAHF/SAHF and AES-NI; no AVX, AVX2, FMA or AVX-512. Linux, `x86_64-unknown-linux-gnu` | Scalar (no SIMD level detected) | `ci-runner-8`, a VM with this CPU model ([tally-determinism report §4](../reviews/2026-10-20-tally-determinism.md#4-machines-and-builds)) |

Core-API ships on x86-64-v2-AES. Any x86-64 host can provide it as a VM with this CPU model, which is how a verifier on other hardware can match.

A CPU model, OS, target or backend (for example a GPU) is added as a row once it passes the reference-vector check of ADR-0071 point 9 twice, in separate processes. The row lands in the same merge request as the evidence, without a new ADR. A platform that fails a later check is removed until it passes again.

- **[BT-17]** Core-API MUST compute and post the cipher tally on a platform listed in this section. Verifiers SHOULD compute and attest it on one.

## 2. Catalog

| Type `id` | Common names | Status |
|---|---|---|
| `single_choice/v1` | Plurality, first-past-the-post, yes/no referendum | ✅ [`protocol::ballot::single_choice`](../../protocol/src/ballot/single_choice.rs), with `weighting = none` |
| `multi_choice/v1` | Approval, k-of-n, grouped choices (legacy type 0) | 📐 |
| `multi_choice/v1` + `weighting: budget` | Cumulative / share distribution (legacy type 1) | 📐 |
| `score/v1` | Score / range voting | 📐 |
| `ranked/v1` (positional) | Borda count and other positional methods | 📐 |
| `ranked/v1` (elimination) | IRV / STV, Condorcet methods | Deferred after v1 ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)) |

### 2.1 `single_choice/v1`
- **Parameters:** `candidates` (count *J*), `allow_blank` (bool), `weighting`. The Solidity-ABI struct of [BT-14], in [`contracts/src/interfaces/BallotTypes.sol`](../../contracts/src/interfaces/BallotTypes.sol):

  ```solidity
  struct SingleChoiceParams { uint16 candidates; bool allowBlank; uint8 weighting; }
  ```

  `weighting` codes follow the table of §1.3: `0` none, `1` scale, `2` budget. The JSON view is `{"candidates": 3, "allow_blank": true, "weighting": "none"}`.
- **Valid parameters** (**Proposed**): `1 ≤ candidates ≤ 512`, the ballot-size cap `MAX_BALLOT_BLOCKS` of [`protocol::fhe`](../../protocol/src/fhe.rs) (one block per candidate); only `weighting = 0` until `scale` and `budget` are built (#58). Other parameters, and parameter bytes that are not the canonical encoding of valid ones, are refused.
- **Encoding:** a one-hot vector of *J* `FheBool`s; `m_j = 1` for the chosen candidate $C_j$.
- **Validity:** `Σ m_j = 1`, or `Σ m_j ≤ 1` when `allow_blank`. Its fixed sequence of TFHE-rs operations ([ADR-0071](../adr/0071-canonical-tally-computation.md) point 7) is the rustdoc of `SingleChoice::valid`: the entries cast to `FheUint8` (`FheUint16` above 255 candidates), summed as a left fold in entry order with `add_parallelized`, then `eq(1)` or `le(1)`.
- **Tally:** element-wise sum. **Result:** count per candidate (and blanks = counted ballots − Σ counts when `allow_blank`).
- A yes/no referendum is `single_choice` with two candidates; adding `abstain` makes three.
- *Alternative considered:* encoding the choice as one index (`FheUint`) gives smaller ballots, but turning it into per-candidate counts needs *J* homomorphic equality tests per ballot. One-hot is cheaper overall.

### 2.2 `multi_choice/v1`
- **Parameters:** `groups: [{ candidates: J_g, min: a_g, max: b_g }]`, `weighting`.
- **Encoding:** for `weighting ≠ budget`, one `FheBool` per candidate, groups concatenated in order. For `budget`, one `FheUint<ℓ>` per candidate, with *ℓ* the smallest block-aligned width holding `weight_max` (§1).
- **Validity:** for every group *g*, `a_g ≤ Σ_{j∈g} m_j ≤ b_g`. With `budget`, the upper bound is `min(b_g, w)`, and every entry is also checked to be at most `w` (§1).
- **Tally:** element-wise sum (scaled by *w* when `scale`). **Result:** count (or points) per candidate per group.
- Approval voting is one group with `min = 0, max = J`. "Choose exactly *x*" is `min = max = x`.
- Legacy mapping: the prototype's `election_type = 0` is this type with `weighting = none`. `election_type = 1` (entries bounded by `share_count`) is `weighting = budget`.

### 2.3 `score/v1`
- **Parameters:** `candidates` *J*, `score_min`, `score_max`, `weighting`.
- **Encoding:** one `FheUint<ℓ>` per candidate, with `ℓ = ⌈log₂(score_max + 1)⌉` rounded up to whole blocks (§1).
- **Validity:** `score_min ≤ m_j ≤ score_max` for every *j*. The upper bound is always checked, because a block-aligned entry can hold values above `score_max` (§1). The lower bound needs a check only when `score_min > 0`.
- **Tally:** element-wise sum. **Result:** total score per candidate. The average is total ÷ counted ballots, and the count of counted ballots is public.

### 2.4 `ranked/v1` (positional)
- **Parameters:** `candidates` *J*, `ranks` *r* (how many positions a voter fills, `r ≤ J`), `require_full` (bool), `points: [p_1 … p_r]` (e.g. Borda: `p_ρ = J − ρ`), `weighting`.
- **Encoding:** a *J × r* matrix of `FheBool`; `m_{j,ρ} = 1` when candidate $C_j$ is ranked at position *ρ*.
- **Validity:** every row and every column sums to at most 1; with `require_full`, every column sums to exactly 1.
- **Tally:** sum of the matrices. **Result:** points per candidate `Σ_ρ p_ρ · v_tally[j,ρ]`, computed after decryption. Decrypting the aggregated matrix reveals only how many voters placed each candidate at each rank.

### 2.5 Elimination and pairwise methods

> **Deferred after v1** ([BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).

IRV/STV need rounds of elimination: each round's counts depend on earlier eliminations, so they need either one threshold decryption per round or a much heavier homomorphic circuit. Condorcet methods need a pairwise-preference matrix per ballot. Both are feasible in principle but **not designed yet**. The cheapest next step is the pairwise-matrix encoding: its tally stays additive, so it fits this framework and supports Condorcet methods (not IRV/STV).

## 3. Open questions
- ❓ Maximum supported sizes (candidates, ranks, voters) per type, given proof time on voter devices, on-chain ballot size and sanitization cost. Set by benchmarks before v1 ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)).
