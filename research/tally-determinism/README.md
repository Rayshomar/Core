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
./run-matrix.sh                      # default matrix, ~15 runs, results in results/<hostname>/default/
```

The matrix varies `--order` × `--threads` for classic PBS, one lazy-carry run, and `--deterministic-pbs` × `--threads` for multi-bit PBS. Other builds: `BUILD=dif4 FEATURES=force-fft-dif4 ./run-matrix.sh`, `BUILD=noavx512 NO_DEFAULT_FEATURES=1 ./run-matrix.sh`, `BUILD=native RUSTFLAGS="-C target-cpu=native" ./run-matrix.sh`. `N`, `L`, `W` and `SEED` override the sizes.

To compare machines, copy each machine's `results/<hostname>/` into one checkout and rerun `./run-matrix.sh` there (it ends by comparing every report with the same name across `results/*/<build>/`), or compare files directly:

```bash
cargo run --release -- compare results/hostA/default/X.json results/hostB/default/X.json
```

`compare` labels the runs A, B, …, prints for every stage `agree` or the groups of runs that agree (`A,B | C`) with the first differing element, and ends with the first diverging stage. It exits 1 if any stage other than the informational `server_key` differs.

## What the environment records, and its limits

- CPU model and flags (`/proc/cpuinfo`), OS and kernel, hostname, rayon threads and available parallelism.
- Versions of tfhe, tfhe-fft, tfhe-ntt, tfhe-csprng, tfhe-zk-pok, pulp and rayon from `Cargo.lock`; `rustc -vV`, target, profile, `RUSTFLAGS`, compile-time target features, crate features.
- **SIMD:** `pulp_simd` is the level pulp detects at run time (`x86-v4` = AVX-512, `x86-v3` = AVX2 + FMA). tfhe depends on tfhe-fft with its default features, which include `avx512`, so tfhe-fft uses AVX-512 whenever the CPU has it, even without this crate's `avx512` feature; `RUSTFLAGS` cannot lower a run-time detection either. Forcing AVX2 or scalar FFTs on an AVX-512 machine needs another CPU (or a VM CPU model without AVX-512).
- **FFT algorithm:** TFHE-rs 1.8.1 picks its FFT algorithm by timing candidates when a process starts (`Method::Measure(10 ms)`), and does not expose the choice. `fft_algo` reports what a separate plan with the same method picks in the same process, a proxy only. The `force-fft-dif4` feature pins the algorithm.
