# Tally determinism harness

Research for [review FEAS-03](../../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact) (issue #21): does the cipher tally come out byte-identical across CPUs, thread counts and builds? Evidence for [BT-06](../../docs/protocols/ballot-types.md#1-the-ballot-type-framework).

From a seed, the harness builds the same keys and ballots on any machine, runs the pipeline of [ballot types §1.1](../../docs/protocols/ballot-types.md#11-from-ballot-to-tally) on *N* `single_choice` ballots of *L* `FheBool` entries, and writes one JSON report with a SHA-256 of the canonical (`safe_serialize`) bytes of every input and stage, plus the run's environment. `compare` then shows where runs diverge.

This crate is **not in the Cargo workspace** (own `[workspace]` and `Cargo.lock`), so `cargo build --workspace` and the default CI never compile TFHE-rs. tfhe is pinned to `=1.8.1`. It is research code: it holds the client key and decrypts the tally to check it, which Core never does (P3).

## Pipeline

| Stage | What | Report field |
|---|---|---|
| Inputs | Keys from a seeded `CompressedXofKeySet` (client key, compact public key and server key, compressed); CRS from a reseeded engine; ballots with `build_with_proof_packed_seeded` ([FEAS-07](../../docs/reviews/2026-10-11-security-ux-review.md#feas-07-seeded-encryption-exists)) | `inputs.*` |
| Server key | Decompressed `ServerKey` (bootstrapping keys in the Fourier domain); informational in `compare` | `stages.server_key` |
| Expand | `verify_and_expand` with the casting key, i.e. the sanitizing mode ([BT-09]) | `stages.expanded[i][j]` |
| `Valid` | `Σ m_j == 1`, cast to `FheUint8`, left fold | `stages.valid[i]` |
| Sanitize | `valid.select(m_j, trivial 0)` | `stages.sanitized[i][j]` |
| Widen | cast to `FheUint<W>` | `stages.widened[i][j]` |
| Sum | per entry over ballots, shape from `--order`, carries from `--carry` | `stages.tally[j]` |

Every input is seed-deterministic, so nothing is written to and loaded from a file. Ballots 1, 5, 9, … are all zeros and 2, 6, 10, … have two ones, so `Valid` must zero them; `check` holds the plaintext ballots, the expected and the decrypted tally.

## Knobs

`tally-determinism run --help` lists them.

| Flag | Values (default) | Meaning |
|---|---|---|
| `--seed` | u64 (1) | Seed of keys, CRS and ballots |
| `--n`, `--l`, `--w` | 16, 4, 16 | Ballots, entries per ballot (≤ 255), tally width (8/16/32/64) |
| `--pbs` | `classic` \| `multibit` | `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` ([src/Design.md §12](../../src/Design.md#12-legacy-prototype-in-src)), or `PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (the only multi-bit set in 1.8.1 with a casting key from the same PKE parameters; it runs on CPU too) |
| `--deterministic-pbs` | `on` \| `off` | `set_deterministic_pbs_execution`; a no-op for classic PBS |
| `--order` | `sequential` \| `tree` \| `rayon` | Left fold; fixed balanced tree (levels in parallel); rayon `reduce_with` (shape depends on work stealing) |
| `--carry` | `propagate` \| `lazy` | `add_parallelized` (propagate every add) or `smart_add_parallelized` (propagate only when needed) plus one final `full_propagate_parallelized` |
| `--threads` | n (0 = rayon default) | Rayon pool size; TFHE-rs's internal parallelism uses the same pool |
| `--out` | path | Default `results/<hostname>/<knobs>.json` |

Build-time knobs are cargo features: `avx512` (default, forwards to `tfhe/avx512`) and `force-fft-dif4` (`tfhe/experimental-force_fft_algo_dif4`, see below).

## Runbook

Prerequisites: the repository's Rust toolchain (`rust-toolchain.toml` at the root, picked up automatically) and access to crates.io or the mirror in `~/.cargo/config.toml`. Keys, CRS and ballots take ~20 s per run on a laptop.

```bash
cd research/tally-determinism
cargo test --release                 # correctness: tally = plaintext count of valid ballots (~1 min)
MACHINE=<label> ./run-matrix.sh      # full matrix, 18 cells × 2 runs, results in results/<label>/default/
cargo run --release -- summary results > results/SUMMARY.md
```

The full matrix (N = 32, L = 4, W = 16) varies `--order` × `--threads` 1 / 2 / all for classic PBS, lazy carry per order, `--deterministic-pbs off` for classic PBS (a no-op there), and `--deterministic-pbs` × `--threads` for multi-bit PBS; every cell runs `REPEAT` (2) times, each in its own process, as `<cell>_r<k>.json`. `MATRIX=quick` runs 4 of the cells, for other builds:

| Build | Command | What changes |
|---|---|---|
| `default` | `./run-matrix.sh` | SIMD path pulp detects on the CPU |
| `cap-v3`, `cap-scalar` | `PULP_PATCH=1 TD_SIMD=v3 BUILD=cap-v3 MATRIX=quick ./run-matrix.sh` (`scalar` likewise) | Built against a copy of pulp 0.22.2 whose run-time feature detection also asks `TD_SIMD`: `v3` hides AVX-512, `scalar` every x86 feature, so tfhe-fft, tfhe-ntt and tfhe's pulp code take the AVX2 or scalar kernels; the report's `pulp_simd` comes from the same detection |
| `native` | `BUILD=native RUSTFLAGS="-C target-cpu=native" MATRIX=quick ./run-matrix.sh` | Compile-time target features of all code |
| `dif4` | `BUILD=dif4 FEATURES=force-fft-dif4 ./run-matrix.sh` (full matrix) | FFT plan pinned to Dif4 instead of measured, see [FFT plan](#fft-plan) |
| `cap-scalar-dif4` | `PULP_PATCH=1 TD_SIMD=scalar BUILD=cap-scalar-dif4 FEATURES=force-fft-dif4 MATRIX=quick ./run-matrix.sh` | Scalar kernels with the pinned plan |
| `noavx512` | `BUILD=noavx512 NO_DEFAULT_FEATURES=1 MATRIX=quick ./run-matrix.sh` | tfhe without its `avx512` feature (tfhe-fft keeps it, see below) |

`N`, `L`, `W` and `SEED` override the sizes, `RESUME=1` skips reports that exist. On CI, the manual `tally-determinism` job runs the quick matrix once per cell for the `dif4` and `cap-scalar-dif4` builds (and `cap-v3-dif4` on an AVX-512 runner) with `MACHINE=ci-runner-<id>`; the results are its artifact (and a base64 `tar.gz` in its log). Compare machines on pinned-plan builds only: with a measured plan the bytes change with the plan, see below.

To compare machines, put each machine's `results/<label>/` into one checkout: `./run-matrix.sh` ends by comparing every report with the same name across `results/*/<build>/`, `summary` tabulates everything, or compare files directly:

```bash
cargo run --release -- compare results/hostA/default/X.json results/hostB/default/X.json
```

`summary` groups runs by machine, build, size, PBS kind, `--deterministic-pbs`, order, carry, threads and repetition, and for each of these variables compares the runs that differ only in it.

Results: `results/<machine>/<build>/`, summarized in [`results/SUMMARY.md`](results/SUMMARY.md). Only `SUMMARY.md` is tracked; `results/*/` is git-ignored. The 125 reports behind the summary are in the history: `git restore --source=f61f4d4 -- results/i7-10510u results/ci-runner-8` brings them back. How each was produced (#81):

| Machine/build | Runs |
|---|---|
| `i7-10510u/default` | Full matrix ×2, plus r3–r5 of classic · sequential · all threads; measured FFT plan |
| `i7-10510u/fft-trace` | N = 1, L = 1, W = 8: 20 classic and 10 multi-bit processes of the default build ([FFT plan](#fft-plan)) |
| `i7-10510u/dif4` | Full matrix ×2 |
| `i7-10510u/cap-scalar-dif4` | Quick matrix ×2. The session's sandbox could not set `TD_SIMD`, so its pulp copy defaulted the cap to `scalar`; every report has `pulp_simd: none` |
| `ci-runner-8/dif4`, `ci-runner-8/cap-scalar-dif4` | Quick matrix ×1, CI job [733](https://gitlab.raygostaran.ir/rayshomar/core/-/jobs/733). The runner is a VM with the CPU model x86-64-v2-AES (`QEMU Virtual CPU version 2.5+`, no AVX), so pulp detects no SIMD level and both builds run the scalar kernels |

`compare` labels the runs A, B, …, prints for every stage `agree` or the groups of runs that agree (`A,B | C`) with the first differing element, and ends with the first diverging stage. It exits 1 if any stage other than the informational `server_key` differs.

## What the environment records, and its limits

- CPU model and flags (`/proc/cpuinfo`), OS and kernel, hostname, rayon threads and available parallelism.
- Versions of tfhe, tfhe-fft, tfhe-ntt, tfhe-csprng, tfhe-zk-pok, pulp and rayon from `Cargo.lock`; `rustc -vV`, target, profile, `RUSTFLAGS`, compile-time target features, crate features.
- **SIMD:** `pulp_simd` is the level pulp detects at run time (`x86-v4` = AVX-512, `x86-v3` = AVX2 + FMA). tfhe depends on tfhe-fft with its default features, which include `avx512`, so tfhe-fft uses AVX-512 whenever the CPU has it, even without this crate's `avx512` feature; `RUSTFLAGS` cannot lower a run-time detection either. Forcing AVX2 or scalar FFTs on a machine with more takes the patched pulp of the `cap-*` builds (or a VM CPU model without those features).
- **FFT plan:** see below. `fft_algo` is tfhe's own plan (`tfhe <base algorithm>/<base size>`), read from its plan cache through the plan's `Debug` form, since tfhe keeps it private. Reports written before this (`measured …`, the `default` runs r1 and r2) hold a proxy instead: what a separate ordered plan picked in the same process.

## FFT plan

TFHE-rs 1.8.1 picks the plan of its 64-bit FFT once per process by timing candidates (`Method::Measure(10 ms)`), so the choice can change from one process to the next on the same machine. The decompressed server key holds the bootstrapping keys in the Fourier domain of that plan, and every PBS uses it. The `force-fft-dif4` feature (`tfhe/experimental-force_fft_algo_dif4`) pins the plan to Dif4 with base size *n*.

Trace on the i7-10510U (`i7-10510u/fft-trace`, N = 1, L = 1, 30 processes): every `server_key` and `expanded` digest is determined by the plan the process measured (classic: `Dif4/1024` ×17 → `d29b8615…`, `Dif8/512` ×3 → `9558d091…`; multi-bit: `Dif4/1024` ×10). `results/SUMMARY.md` labels each `server_key` group with its plans.
