# ADR-0070: Compute the cipher tally in one canonical, bit-exact way

- **Status:** Proposed
- **Date:** 2026-10-20
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization) points 1–3 (how `Valid`, sanitization and the sum are computed, so that "the computation is deterministic" holds byte for byte); [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 2 (the tally a verifier recomputes and compares by hash). Roadmap decision D-26.

## Context

Verifiers attest $\mathbf{c}_{\text{tally}}$ by comparing their `tally_hash` with the one Core-API posted ([BA-22](Base_Architecture.md#ba-22-tally-attestations)), so their recomputation must give the same bytes. [Review FEAS-03](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact) found that no document promises this across machines, and listed three options: (1) a canonical computation checked by CI across CPU types; (2) verifiers attest the counted list and their own tally hash, and decryption proceeds on any tally matched by enough verifiers; (3) research a way to check that two tallies are equal without equal bytes.

The [tally-determinism report](../reviews/2026-10-20-tally-determinism.md) (#81, #82) measured TFHE-rs 1.8.1 on two machines (a laptop with AVX2 and a QEMU CI runner without SIMD), 125 runs:

- **Changes the bytes:** the FFT plan, which TFHE-rs measures once per process; the SIMD kernel level (scalar or AVX2 + FMA), from the first PBS on; the shape of the sum; carry handling; the rayon pool size, through TFHE-rs's choice of carry-propagation algorithm; multi-bit PBS without `set_deterministic_pbs_execution(true)`.
- **Does not:** the machine, once all of these are fixed, on scalar kernels; repetition; the deterministic flag on classic PBS; key, CRS and seeded-ballot generation.
- With the plan pinned to Dif4, scalar kernels, classic PBS, a fixed tree, carries propagated after every addition and 1–2 threads per pool, both machines agreed at every stage. Its confidence that this holds on every x86-64 CPU is *Likely*; for aarch64 and for the AVX2 kernels across AVX2 CPUs, *Speculative* ([report §6](../reviews/2026-10-20-tally-determinism.md#6-conclusions)).
- Scalar kernels cost about 3–5× AVX2; carries propagated after every addition make the sum about 60 % of the time ([report §8](../reviews/2026-10-20-tally-determinism.md#8-timings-feas-04)).

So option 1 works on the evidence, but only with every condition enforced, and only on the CPU classes checked.

## Decision

We will compute the cipher tally in one canonical computation, `tally/v1`, and check it across CPUs.

1. **Scope.** The canonical computation covers every step from the proven ballot lists to $\mathbf{c}_{\text{tally}}$: expansion in the sanitizing mode ([BT-09]), `Valid`, sanitization by `select`, the invalid-count entry ([BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization) point 5), widening to `FheUint<W>`, weighting and the sum. Core-API's Tally worker, `rayshomar-cli verify-tally`, `attest-tally` and `verify` all run it, from the same `protocol` crate code.
2. **Library and PBS.** TFHE-rs pinned exactly (`=1.8.1` today), with tfhe-fft, tfhe-ntt and pulp fixed by the lock file; classic (KS-)PBS parameters; multi-bit PBS is not used. `set_deterministic_pbs_execution(true)` is still set on the server key, so a later switch of parameters cannot make the computation silently non-deterministic. A new TFHE-rs version or parameter set is a new computation version and must pass the check of point 8 before any release that uses it.
3. **FFT plan.** Every build that computes the tally enables `tfhe/experimental-force_fft_algo_dif4`, which pins the plan to Dif4 with base size *n*.
4. **Kernels: scalar.** The reference backend is TFHE-rs on CPU with **scalar kernels**: pulp's run-time SIMD detection is turned off in every build that computes the tally, so tfhe-fft, tfhe-ntt and tfhe's own pulp code never take AVX2 or AVX-512 paths. Until TFHE-rs offers a switch for this, the workspace carries a patched pulp (as the research harness does) through `[patch.crates-io]`. The reference target is `x86_64-unknown-linux-gnu`; another target or OS is accepted once the check of point 8 covers it.
5. **One thread per operation.** Every TFHE-rs operation of the computation runs where `rayon::current_num_threads()` is 1, that is inside a one-thread rayon pool, so `add_parallelized` always takes the sequential carry propagation. Parallelism comes only from running independent operations (ballots, nodes of one tree level) in separate one-thread pools; their results do not depend on scheduling. No rayon reduction (`reduce`, `reduce_with`, `sum`) runs over ciphertexts.
6. **Inside a ballot.** Each ballot type defines `Valid`, weighting and its invalid-count term as a fixed sequence of TFHE-rs operations, documented in its rustdoc and versioned with its `id`. Sums inside `Valid` are left folds in entry order, with `add_parallelized`.
7. **The sum.** For each tally entry, the leaves are the widened (and weighted) sanitized entries of the counted ballots, in ascending order of their ballot index on the BBSC. They are added in a fixed balanced binary tree: at each level, positions (0, 1), (2, 3), … are added, and an odd last element moves up unchanged, until one ciphertext remains. Every addition is `add_parallelized`, which propagates the carries. The invalid-count entry is summed in the same way.
8. **Cross-CPU check in CI.** `test-vectors/` holds reference digests (SHA-256 of the `safe_serialize` bytes of every stage) of `tally/v1` for fixed seeds, sizes and widths, including a weighted case and *W* = 32. A CI job recomputes them, and fails on any difference, on every runner CPU class available, at least two distinct x86-64 CPU models, one of them physical. It runs whenever the lock file entries of tfhe, tfhe-fft, tfhe-ntt, pulp or rayon, the toolchain, or the computation's code change, and before each release. The release manifest ([BA-24](Base_Architecture.md#ba-24-signed-release-manifest)) lists only builds that passed.
9. **Self-test before attesting.** Core-API before it posts a tally, and `verify-tally`, `attest-tally` and `verify` before they report or attest, recompute a small built-in vector of point 8 and compare its digests. On a difference they stop, report the CPU and build, and neither post nor attest. A verifier on an unchecked CPU class thus fails visibly before the election instead of withholding a matching attestation.
10. **❓ If a supported CPU class cannot reproduce the reference bytes**, this ADR picks no fallback. The owner decides between FEAS-03's other options, both **Proposed**:
    - **Option 2:** verifiers attest the counted list and their own tally hash, and the decryption window opens for any tally that *q* verifiers matched. It still needs agreement among those verifiers, so verifiers of one CPU class can attest while others cannot.
    - **Option 3:** research an equality check of two tallies that does not need equal bytes.
11. **❓ Open, for the owner:**
    - **AVX2 as the canonical kernel level** (about 4× faster): needs a second AVX2 CPU (Intel and AMD) and an AVX-512 CPU capped to AVX2 to agree first.
    - **Lazy carries** (`smart_add_parallelized` and one final propagation; the sum 3–5× faster): needs a cross-machine run first.
    - **GPU:** the CUDA backend is not a reference backend; a GPU-computed tally would count only if its bytes matched, which nothing suggests.
    - **aarch64** (for example Apple Silicon verifiers): scalar kernels should agree, but this is untested.

## Consequences

- **Positive:**
  - Attestation by hash ([BA-22](Base_Architecture.md#ba-22-tally-attestations)) keeps working; no protocol or contract change.
  - Any party with an x86-64 CPU can recompute the tally, independent of its core count and SIMD features.
  - Divergence is caught by CI before a release and by the self-test before an election, not by a failed attestation at Finishing.
- **Negative:**
  - Scalar kernels are about 3–5× slower than AVX2, and the propagated sum is the slowest variant; for 10,000 ballots of 4 entries, roughly 40 core-hours for Core and again for each verifier ([report §8](../reviews/2026-10-20-tally-determinism.md#8-timings-feas-04), extrapolated). This weighs on [FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-04-verification-cost-is-multiplied-across-parties) and the verifier target of [BA-09](Base_Architecture.md#ba-09-proof-setting-and-performance-targets).
  - The computation relies on an experimental TFHE-rs feature and on a patched pulp, which every TFHE-rs upgrade must re-check.
  - Until the check covers them, verifiers on aarch64 or other targets are not supported.
- **Follow-ups:** the open items of point 11; ask Zama for a supported way to pin the FFT plan and the kernel level, and to choose the carry algorithm without the pool size; re-run the check with the production parameter set ([BA-06](Base_Architecture.md#ba-06-threshold-key-backend)).

## Implementation impact

- **Docs and requirements:**
  - [Ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework): the ❓ of [BT-06] points to the report and this ADR; new §1.5 with **[BT-15]** (the canonical computation) and **[BT-16]** (the self-test).
  - [Threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) step 4 and the last item of §6; [src/Design.md §6 and §9](../../src/Design.md#6-background-workers) (the Tally worker's tree and pools); [wasm/Design.md §9](../../wasm/Design.md#9-local-use-rayshomar-cli) (`verify-tally`).
  - [Overview §12.1](../overview.md#121-abbreviations): *FFT* and *SIMD*.
  - Status lines of BA-04 and BA-22.
- **Built code affected:** none. The research harness in `research/tally-determinism/` stays as it is.
- **Migration:** none; no tally has been computed yet.
- **Criticality:** security-critical. A wrong or non-canonical tally either blocks every attestation (the attempt fails) or lets a tally be attested that honest verifiers cannot check (S7). The reference digests are the conformance vectors and land first.
- **Order:**
  - **#24 (M1-5), tally task:** implement `tally/v1` in the `protocol` crate (points 1–7): the pinned features, the patched pulp, one-thread pools and the tree; the reference digests in `test-vectors/` and the cross-CPU CI job (point 8), FHE-heavy, outside the default pipeline; tests cite [BT-06] and [BT-15].
  - **#42 (M4-4), Tally worker:** run the computation of #24 in one-thread pools, ballots and tree nodes in parallel, leaves in counted-list order; run the self-test before `postTally` ([BT-16]).
  - **#45 (M5-3), verifier commands:** `verify-tally`, `attest-tally` and `verify` use the same code and the self-test, and refuse on a difference ([BT-15], [BT-16]); the release manifest lists only checked builds.

## Related

- [Tally-determinism report](../reviews/2026-10-20-tally-determinism.md), [review FEAS-03 and FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact), [research harness](../../research/tally-determinism/README.md)
- [BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-05](Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-09](Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-24](Base_Architecture.md#ba-24-signed-release-manifest)
- [Ballot types](../protocols/ballot-types.md), [threshold decryption](../protocols/threshold-decryption.md)
- Issues #21, #24, #42, #45, #81, #82
