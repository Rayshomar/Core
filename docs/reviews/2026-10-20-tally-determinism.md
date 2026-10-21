# Tally Determinism: Is the Cipher Tally Bit-Exact Across Machines?

> **Status:** Research report · **Scope:** [review FEAS-03](2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact), answered from the 125 runs of the #81 harness [`research/tally-determinism/`](../../research/tally-determinism/README.md) on the issue branch of #21 at `f5f46ad`; timings for [FEAS-04](2026-10-11-security-ux-review.md#feas-04-verification-cost-is-multiplied-across-parties) · **Date:** 2026-10-20
>
> Terms and abbreviations: [overview §12](../overview.md#12-notation-and-glossary). Requirement: [BT-06](../protocols/ballot-types.md#1-the-ballot-type-framework). This report states evidence and proposes; the decision taken on it is [ADR-0071](../adr/0071-canonical-tally-computation.md), which also pins the platform to x86-64-v2-AES. Confidence levels are those of the [2026-10-11 review §1](2026-10-11-security-ux-review.md#1-how-to-read-this-report).

---

## 1. Question

Verifiers attest $\mathbf{c}_{\text{tally}}$ by comparing their `tally_hash` with Core's ([BA-22](../adr/Base_Architecture.md#ba-22-tally-attestations)), so every byte must match. Does TFHE-rs 1.8.1 give byte-identical results for expansion, `Valid`, sanitization, widening and the sum, across CPUs, SIMD levels, thread counts, operation orders, carry handling, PBS kinds and builds? If so, under which conditions; if not, which FEAS-03 option remains?

## 2. Summary

**Yes, under a fully pinned computation, on the two machines tested.** With the FFT plan pinned to Dif4, scalar kernels, classic PBS, a fixed sum shape, carries propagated after every addition and a fixed rayon pool size, both machines produced identical digests at every stage. Every one of these conditions matters: relaxing any one changed the bytes.

| Variable | Changes the bytes? | First stage that differs | Fix |
|---|---|---|---|
| FFT plan (measured per process) | Yes, between processes on one machine | `server_key`, then `expanded` | Pin Dif4 (`tfhe/experimental-force_fft_algo_dif4`) |
| SIMD kernels (scalar vs AVX2 + FMA) | Yes, even with the plan pinned | `expanded` (first PBS) | One kernel level for all parties; only scalar shown to agree |
| Machine, same kernels (scalar) | No (2 machines, 4 configurations) | — | — |
| Rayon pool size (1, 2 vs 8) | Yes | `valid` (first integer addition) | Fixed pool size; 1 and 2 agree |
| Sum shape (fold, tree, rayon) | Yes; rayon has no fixed shape | `tally` | One fixed shape |
| Carry handling (propagate vs lazy) | Yes | `tally` | One fixed mode |
| Multi-bit PBS, deterministic flag off | Yes, run to run | `expanded` | Classic PBS (or the flag on) |
| Classic PBS, deterministic flag | No (no-op) | — | — |
| Keys, CRS, seeded ballots | No, on any machine | — | — |

FEAS-03 option 1 (a canonical computation, checked by CI) is therefore feasible. TFHE-rs does not promise it: it holds only while every condition is enforced, on the CPU classes that have been checked (§7).

## 3. Method

- **Harness** ([README](../../research/tally-determinism/README.md#pipeline)): from a seed, it builds keys (`CompressedXofKeySet`), the CRS (reseeded engine) and *N* `single_choice` ballots of *L* `FheBool` entries (`build_with_proof_packed_seeded`, [FEAS-07](2026-10-11-security-ux-review.md#feas-07-seeded-encryption-exists)), so every input is the same on every machine without copying files. It runs the pipeline of [ballot types §1.1](../protocols/ballot-types.md#11-from-ballot-to-tally): `verify_and_expand` in the sanitizing mode ([BT-09]); `Valid` = $(\sum_j m_j = 1)$ as a left fold over `FheUint8`; `select` sanitization; a cast to `FheUint<W>`; the sum per entry.
- **Digests:** SHA-256 of the `safe_serialize` bytes ([DF-01]) of every input and of every element of every stage. `compare` and `summary` report the first stage and element that differ.
- **Correctness:** each run decrypts its tally with the research client key and compares it with the plaintext count of valid ballots (ballots 1, 5, 9, … are all zeros and 2, 6, 10, … have two ones, so `Valid` must zero them). All 125 runs report `ok: true`.
- **Parameters:** seed 1, *N* = 32, *L* = 4, *W* = 16 for the matrix; *N* = 1, *L* = 1, *W* = 8 for the FFT trace. Classic PBS uses `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, multi-bit `PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (the only multi-bit set of 1.8.1 with a casting key; it runs on CPU), both with the dedicated PKE and casting parameters.
- **Matrix** ([runbook](../../research/tally-determinism/README.md#runbook)): order (`sequential` left fold, `tree` fixed balanced tree, `rayon` `reduce_with`) × threads (1, 2, all) for classic PBS; lazy carry per order; `--deterministic-pbs off`; multi-bit PBS with the flag on and off at 1 and all threads. Each cell runs twice, each time in its own process. The `quick` matrix is 4 of these cells.
- **Builds:** `default` (pulp's run-time SIMD detection, measured FFT plan); `dif4` (plan pinned); `cap-scalar-dif4` (a research copy of pulp 0.22.2 whose detection reports no x86 feature, so tfhe-fft, tfhe-ntt and tfhe's own pulp code take the scalar kernels, plan pinned); `fft-trace` (default build, 30 processes, records tfhe's own plan).

## 4. Machines and builds

| Machine | CPU | SIMD (pulp level, FFT kernels) | Logical CPUs | OS | Builds (runs) |
|---|---|---|---|---|---|
| `i7-10510u` (laptop) | Intel Core i7-10510U @ 1.80 GHz (Comet Lake, 4 cores / 8 threads; AVX2, FMA, no AVX-512) | `x86-v3`, AVX2 + FMA; scalar in `cap-scalar-dif4` | 8 | Linux 6.18.57-2-lts | `default` (41), `dif4` (38), `cap-scalar-dif4` (8), `fft-trace` (30) |
| `ci-runner-8` (CI job [733](https://gitlab.raygostaran.ir/rayshomar/core/-/jobs/733)) | `QEMU Virtual CPU version 2.5+`: a VM with the CPU model x86-64-v2-AES (SSSE3, SSE4.1, SSE4.2, POPCNT, CX16, AES; no AVX, no FMA; host CPU unknown) | none, scalar in both builds | 8 | Linux 7.0.0-34-generic | `dif4` (4), `cap-scalar-dif4` (4) |

Every run used tfhe 1.8.1, tfhe-fft 0.10.1, tfhe-ntt 0.7.1, tfhe-zk-pok 0.9.0, pulp 0.22.2, rayon 1.12.0, rustc 1.99.0 (`b940084d7`, LLVM 23.1.1), target `x86_64-unknown-linux-gnu`, `opt-level=3`, no `RUSTFLAGS` (compile-time target features `fxsr,sse,sse2`), crate features `avx512` (+ `force-fft-dif4` where named). The full CPU flags and environment were recorded in each report's `environment`; the table per build is in [SUMMARY.md](../../research/tally-determinism/results/SUMMARY.md#machines-and-builds). Only the summary is kept in the repository; the raw reports are in its history ([harness README](../../research/tally-determinism/README.md#runbook)).

## 5. Results per variable

Raw comparisons: [SUMMARY.md](../../research/tally-determinism/results/SUMMARY.md).

### 5.1 Inputs

Keys, CRS and the 32 ballots have identical digests in every run with the same PBS kind, on both machines ([inputs](../../research/tally-determinism/results/SUMMARY.md#inputs)). Seeded key generation, CRS generation and seeded encryption are bit-exact across these machines, which also supports the Benaloh hook of [BA-05](../adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width) point 3.

### 5.2 FFT plan

TFHE-rs 1.8.1 picks its 64-bit FFT plan once per process by timing candidates (`Method::Measure(10 ms)`). The decompressed server key holds the bootstrapping keys in the Fourier domain of that plan. In the trace (`i7-10510u/fft-trace` in [SUMMARY.md](../../research/tally-determinism/results/SUMMARY.md#machines-and-builds), classic, 20 processes), 17 picked `Dif4/1024` and 3 `Dif8/512`, and the `server_key` and `expanded` digests follow the plan exactly ([README](../../research/tally-determinism/README.md#fft-plan)). The `default` build therefore disagrees with itself between processes ([repeat](../../research/tally-determinism/results/SUMMARY.md#repeat): classic sequential and tree rows). With the plan pinned (`dif4`, `cap-scalar-dif4`), every repetition with classic PBS agrees.

### 5.3 SIMD kernels and machine

- **Same kernels, two machines:** `cap-scalar-dif4` on the laptop and on the CI runner agree at every stage in all 4 quick-matrix cells (classic rayon, sequential, tree with 2 threads; multi-bit sequential) ([machine](../../research/tally-determinism/results/SUMMARY.md#machine)).
- **Different kernels:** `dif4` runs scalar kernels on the runner (no AVX) and AVX2 + FMA on the laptop; they differ from `expanded[0][0]` on, in all 4 cells. On the laptop alone, `cap-scalar-dif4` and `dif4` differ in the same way ([build](../../research/tally-determinism/results/SUMMARY.md#build)).
- The `server_key` digest is the same for scalar and AVX2 kernels with the pinned plan, so the conversion of the keys to the Fourier domain agrees; the difference arises inside the PBS. Which kernel differs (forward or backward FFT, or the Fourier-domain multiply-accumulate) was not isolated.
- Why scalar kernels agree, from the source: tfhe-fft's scalar code uses only IEEE-754 additions, multiplications and `f64::mul_add` (correctly rounded on every platform, in hardware or software), and computes its twiddle factors with its own `sincospi64`, not the platform's `libm`. The vector kernels compute in a different order, so their bytes differ from the scalar ones.

### 5.4 PBS kind and the deterministic flag

- Inputs differ by construction between the two parameter sets ([pbs](../../research/tally-determinism/results/SUMMARY.md#pbs)).
- Classic PBS: `--deterministic-pbs off` and `on` agree on the pinned plan ([deterministic-pbs](../../research/tally-determinism/results/SUMMARY.md#deterministic-pbs)); the flag is a no-op.
- Multi-bit PBS with the flag off differs between repetitions of the same cell, on both builds that ran it (`default`, `dif4`), from `expanded` on ([repeat](../../research/tally-determinism/results/SUMMARY.md#repeat)). With the flag on, repetitions agree, and the scalar runs agree across machines.
- On CPU, multi-bit is slower than classic in this matrix (laptop, `dif4`, sequential, all threads: `valid` 14.7 s vs 8.6 s, sum 38.9 s vs 23.7 s).

### 5.5 Order of the sum

`sequential`, `tree` and `rayon` give different `tally` bytes for the same sanitized inputs, on both machines ([order](../../research/tally-determinism/results/SUMMARY.md#order)): ciphertext addition plus carry propagation is not associative in its bytes, only in its plaintext. `rayon` and `tree` agree with all 8 threads but not with 2: `reduce_with` happens to build the balanced tree on 8 threads, but its shape depends on work stealing.

### 5.6 Carry handling

`add_parallelized` after every addition (`propagate`) and `smart_add_parallelized` with one final propagation (`lazy`) give different `tally` bytes for every order ([carry](../../research/tally-determinism/results/SUMMARY.md#carry)). Lazy runs repeat identically on the laptop; they were not run on the CI runner.

### 5.7 Thread count

- With the plan pinned, 1 and 2 threads agree at every stage, for `sequential` and for `tree`; 8 threads differ from `valid` on, the first integer addition ([threads](../../research/tally-determinism/results/SUMMARY.md#threads); stage-by-stage comparison of the `dif4` reports).
- Cause, from the tfhe 1.8.1 source: `add_parallelized` and `add_assign_with_carry_parallelized` choose between sequential and parallel (Hillis–Steele) carry propagation with `should_parallel_propagation_be_faster(…, rayon::current_num_threads())` (`integer/server_key/radix_parallel/add.rs`). With *p* threads its estimate of the parallel latency is at least $3\lceil b/p \rceil$ PBS for *b* blocks, which is never below *b* when *p* ≤ 3, so pools of 1–3 threads always take the sequential algorithm, for any width. From 4 threads the choice depends on *b*: with 8 threads, both `FheUint8` (4 blocks) and `FheUint16` (8 blocks) switch to the parallel algorithm.
- Outside these two functions, tfhe 1.8.1's CPU integer, shortint, high-level and 64-bit FFT code reads the thread count only to split a conversion to the Fourier domain into chunks, which does not change values; `expanded` agrees across 1, 2 and 8 threads.
- The cross-machine agreement at "all" threads holds only because both machines have 8 logical CPUs.

### 5.8 Repetition

With the plan pinned, every repetition of every classic cell and of multi-bit with the flag on agrees, on both builds and machines ([repeat](../../research/tally-determinism/results/SUMMARY.md#repeat)).

## 6. Conclusions

| # | Conclusion | Confidence |
|---|---|---|
| C1 | A measured FFT plan makes the bytes change from one process to the next on the same machine. Pinning the plan removes this. | Confirmed |
| C2 | The SIMD kernel level changes the bytes from the first PBS on, even with the same plan and server key. | Confirmed |
| C3 | Sum shape, carry handling and the rayon pool size each change the bytes. The pool size acts through tfhe's choice of carry-propagation algorithm; pools of at most 3 threads always take the sequential one. | Confirmed (for *W* = 16 and `FheUint8`); Likely for other widths, from the source |
| C4 | Multi-bit PBS without `set_deterministic_pbs_execution(true)` is not reproducible; classic PBS is, with or without the flag. Multi-bit brings no speed-up on CPU. | Confirmed |
| C5 | With the plan pinned, scalar kernels, classic PBS, a fixed shape, fixed carries and a fixed pool size, the tally is bit-exact across x86-64 CPUs. | Likely: shown on two machines (one emulated) in 4 configurations, and explained by the scalar code using only exactly specified IEEE-754 operations |
| C6 | The same holds on aarch64 with scalar kernels, and among AVX2 + FMA CPUs with the AVX2 kernels. | Speculative: no evidence yet |
| C7 | Keys, CRS and seeded encryption are bit-exact across machines. | Confirmed (two machines) |

**Answer to FEAS-03.** Option 1 is feasible: specify one canonical computation and check it in CI across CPU types. Options 2 and 3 are not needed on the evidence so far; they remain the fallback if a CPU class that must be supported cannot reproduce the reference bytes. [ADR-0071](../adr/0071-canonical-tally-computation.md) adopts the computation, expects it to match only on listed platforms (x86-64-v2-AES today) and leaves that fallback to the owner.

## 7. Limitations

- **Two machines, one of them emulated.** The runner's CPU is a QEMU model on an unknown host; whether QEMU emulated the floating point (TCG) or ran it on the host (KVM) is not recorded. Cross-machine agreement is shown only for the scalar kernels.
- **Untested CPU classes:** AVX2 + FMA on a second CPU (only one AVX2 machine ran); AVX-512 (no machine had it; the CI job's `cap-v3-dif4` step only runs on an AVX-512 runner); AMD CPUs; aarch64 (Apple Silicon, Graviton) and its NEON paths; Windows and macOS.
- **Untested builds:** `native` (`-C target-cpu=native`), `noavx512`, `cap-v3`; other rustc, tfhe, tfhe-fft or pulp versions.
- **One size and one ballot type:** seed 1, *N* = 32, *L* = 4, *W* = 16, `single_choice` without weighting or `report_invalid`. Other widths change the block count, which matters for the carry algorithm when a pool has 4 or more threads.
- **Parameter sets:** one per PBS kind; the production parameters are not chosen yet ([BA-06](../adr/Base_Architecture.md#ba-06-threshold-key-backend)).
- **Mechanisms are research-grade.** The pinned plan uses tfhe's `experimental-force_fft_algo_dif4` feature, which may change or disappear between versions. Scalar kernels on a CPU with SIMD need a patched pulp; the research patch caps detection through an environment variable.
- **Lazy carry** was run on the laptop only, with 8 threads.
- **GPU** was not tested. TFHE-rs's CUDA backend has its own kernels, and there is no reason to expect it to match CPU bytes (❓).
- The `default` runs r1 and r2 label their FFT plan with a proxy (`measured …`), not tfhe's own plan; the `fft-trace` runs record the real one.

## 8. Timings (FEAS-04)

Wall-clock seconds for *N* = 32 ballots, *L* = 4, *W* = 16, classic PBS, carries propagated, mean of 2 runs ([timings](../../research/tally-determinism/results/SUMMARY.md#timings)). `expand` includes proof verification.

| Machine, kernels | Order, threads | expand | valid | sanitize | sum | Total per ballot |
|---|---|---|---|---|---|---|
| Laptop, AVX2 + FMA (`dif4`) | sequential, 8 | 2.1 | 8.6 | 3.3 | 23.7 | 1.2 |
| Laptop, AVX2 + FMA (`dif4`) | tree, 8 | 2.3 | 9.2 | 3.4 | 19.8 | 1.1 |
| Laptop, AVX2 + FMA (`dif4`) | tree, 1 | 4.6 | 24.2 | 10.5 | 54.8 | 2.9 |
| Laptop, AVX2 + FMA (`dif4`) | tree, 8, lazy carry | 2.4 | 9.8 | 3.8 | 4.1 | 0.6 |
| Laptop, scalar (`cap-scalar-dif4`) | sequential, 8 | 6.5 | 41.7 | 16.4 | 111.0 | 5.5 |
| Laptop, scalar (`cap-scalar-dif4`) | tree, 2 | 11.1 | 68.6 | 30.9 | 158.4 | 8.4 |
| CI runner, scalar (`dif4`) | sequential, 8 | 24.0 | 105.9 | 45.2 | 276.8 | 14.1 |

- **Scalar kernels cost about 3–5× AVX2** on the laptop (expand ×3, `valid` and sanitize ×5, sum ×4.7, at 8 threads). The runner is another 2.5× slower than the laptop's scalar runs.
- **The sum dominates** with carries propagated after every addition: about 60 % of the time. Lazy carry cuts the sum 3× (sequential) to 5× (tree).
- **One thread per operation costs latency, not throughput:** on one thread, the laptop spends 2.9 s per ballot with AVX2, against 1.1 s of wall time with 8 threads (4 cores). Ballots and tree nodes are independent, so a pool of one thread per core keeps the cores busy.
- **Extrapolation, not measured:** for the canonical computation (scalar, one thread per operation), multiply the one-thread AVX2 figure by about 4.7: roughly 14 core-seconds per ballot of 4 entries at *W* = 16 on this laptop. 10,000 such ballots take about 40 core-hours, about 2.5 h on 16 cores, for Core and again for each verifier. Cost grows about linearly with *N*, with *L* and with the number of blocks of *W*.
- Not measured: the EvK download and decompression, larger ballots, the multi-choice and score predicates, and both `ZkComputeLoad` settings; [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) point 3 needs them.
