# ADR-0071: Compute the cipher tally in one canonical way on listed platforms

- **Status:** Accepted · Refined by [ADR-0075](0075-fix-finishing-wire-formats-and-empty-tally.md)
- **Date:** 2026-10-21
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization) points 1–3 (how `Valid`, sanitization and the sum are computed, so that "the computation is deterministic" holds byte for byte); [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 2 (the tally a verifier recomputes and compares by hash). Roadmap decision D-26.

## Context

Verifiers attest $\mathbf{c}_{\text{tally}}$ by comparing their `tally_hash` with the one Core-API posted ([BA-22](Base_Architecture.md#ba-22-tally-attestations)), so their recomputation must give the same bytes. [Review FEAS-03](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact) found that no document promises this across machines, and listed three options: (1) a canonical computation checked by CI across CPU types; (2) verifiers attest the counted list and their own tally hash, and decryption proceeds on any tally matched by enough verifiers; (3) research a way to check that two tallies are equal without equal bytes.

The [tally-determinism report](../reviews/2026-10-20-tally-determinism.md) (#81, #82) measured TFHE-rs 1.8.1 on two machines (a laptop with AVX2 and a CI runner without SIMD), 125 runs:

- **Changes the bytes:** the FFT plan, which TFHE-rs measures once per process; the SIMD kernel level (scalar or AVX2 + FMA), from the first PBS on; the shape of the sum; carry handling; the rayon pool size, through TFHE-rs's choice of carry-propagation algorithm; multi-bit PBS without `set_deterministic_pbs_execution(true)`.
- **Does not:** the machine, once all of these are fixed, on scalar kernels; repetition; the deterministic flag on classic PBS; key, CRS and seeded-ballot generation.
- With the plan pinned to Dif4, scalar kernels, classic PBS, a fixed tree, carries propagated after every addition and 1–2 threads per pool, both machines agreed at every stage. The report rates *Likely* that this holds on every x86-64 CPU, and *Speculative* for aarch64 and for the AVX2 kernels across AVX2 CPUs ([report §6](../reviews/2026-10-20-tally-determinism.md#6-conclusions)).
- The CI runner is a VM with the CPU model **x86-64-v2-AES**: SSSE3, SSE4.1, SSE4.2, POPCNT, CX16 and AES-NI, without AVX, AVX2, FMA or AVX-512. pulp detects no SIMD level there, so even the unpatched build takes the scalar kernels. The laptop matched it only with a patched pulp that hides its AVX2 and FMA. Core-API will be shipped on this platform.
- Scalar kernels cost about 3–5× AVX2; carries propagated after every addition make the sum about 60 % of the time ([report §8](../reviews/2026-10-20-tally-determinism.md#8-timings-feas-04)).

So option 1 works on the evidence, but only with every condition enforced, and only on the CPU classes checked. Of those, only x86-64-v2-AES runs the computation as shipped.

## Decision

We will compute the cipher tally in one canonical computation, `tally/v1`. It is expected to give the same bytes only on the platforms listed in [ballot types §1.6](../protocols/ballot-types.md#16-tally-platforms), which starts with x86-64-v2-AES, the platform Core-API ships on.

1. **Scope.** The canonical computation covers every step from the proven ballot lists to $\mathbf{c}_{\text{tally}}$: expansion in the sanitizing mode ([BT-09]), `Valid`, sanitization by `select`, the invalid-count entry ([BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization) point 5), widening to `FheUint<W>`, weighting and the sum. Core-API's Tally worker, `rayshomar-cli verify-tally`, `attest-tally` and `verify` all run it, from the same `protocol` crate code.
2. **Library and PBS.** TFHE-rs pinned exactly (`=1.8.1` today), with tfhe-fft, tfhe-ntt and pulp fixed by the lock file; classic (KS-)PBS parameters; multi-bit PBS is not used. `set_deterministic_pbs_execution(true)` is still set on the server key, so a later switch of parameters cannot make the computation silently non-deterministic. A new TFHE-rs version or parameter set is a new computation version and must pass the check of point 9 before any release that uses it.
3. **FFT plan.** Every build that computes the tally enables `tfhe/experimental-force_fft_algo_dif4`, which pins the plan to Dif4 with base size *n*.
4. **Kernels: scalar.** The reference backend is TFHE-rs on CPU with **scalar kernels**. On x86-64-v2-AES, pulp's run-time SIMD detection finds no SIMD level, so the kernels are scalar anyway. On a CPU with more, the detection must be turned off, so every build that computes the tally carries a patched pulp (as the research harness does) through `[patch.crates-io]` until TFHE-rs offers a switch. tfhe-fft, tfhe-ntt and tfhe's own pulp code then never take AVX2 or AVX-512 paths on any x86-64 CPU. The build target is `x86_64-unknown-linux-gnu` with its default target features, as tested (no `-C target-cpu`).
5. **One thread per operation.** Every TFHE-rs operation of the computation runs where `rayon::current_num_threads()` is 1, that is inside a one-thread rayon pool, so `add_parallelized` always takes the sequential carry propagation. Parallelism comes only from running independent operations (ballots, nodes of one tree level) in separate one-thread pools; their results do not depend on scheduling. No rayon reduction (`reduce`, `reduce_with`, `sum`) runs over ciphertexts.
6. **Listed platforms.** The computation is expected to give the reference bytes only on a listed platform. The list starts with one row:

   | Platform | Kernels | Checked on |
   |---|---|---|
   | x86-64-v2-AES CPU model (x86-64 with SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CX16, LAHF/SAHF and AES-NI; no AVX, AVX2, FMA or AVX-512), Linux, `x86_64-unknown-linux-gnu` | Scalar (no SIMD level detected) | `ci-runner-8`, a VM with this CPU model ([report §4](../reviews/2026-10-20-tally-determinism.md#4-machines-and-builds)) |

   - **Core-API** runs on a listed platform. It ships on x86-64-v2-AES.
   - **Verifiers** should use a listed platform. Any x86-64 host can provide one as a VM with this CPU model. On another CPU the build still runs the scalar kernels (point 4), but no match is expected, and the self-test of point 10 decides whether the verifier may attest.
   - **Adding a platform.** A CPU model, another OS or target, or another backend such as a GPU joins the list without a new ADR. It must pass the check of point 9 twice, in separate processes. Its row is then added to [ballot types §1.6](../protocols/ballot-types.md#16-tally-platforms) in the same merge request as the evidence. A platform that fails a later check leaves the list until it passes again.
7. **Inside a ballot.** Each ballot type defines `Valid`, weighting and its invalid-count term as a fixed sequence of TFHE-rs operations, documented in its rustdoc and versioned with its `id`. Sums inside `Valid` are left folds in entry order, with `add_parallelized`.
8. **The sum.** For each tally entry, the leaves are the widened (and weighted) sanitized entries of the counted ballots, in ascending order of their ballot index on the BBSC. They are added in a fixed balanced binary tree: at each level, positions (0, 1), (2, 3), … are added, and an odd last element moves up unchanged, until one ciphertext remains. Every addition is `add_parallelized`, which propagates the carries. The invalid-count entry is summed in the same way.
9. **Platform check in CI.** `test-vectors/` holds reference digests (SHA-256 of the `safe_serialize` bytes of every stage) of `tally/v1` for fixed seeds, sizes and widths, including a weighted case and *W* = 32. A CI job recomputes them on every listed platform that has a runner, at least x86-64-v2-AES, and fails on any difference. A listed platform without a runner is checked by hand before each release, or leaves the list. The job runs whenever the lock file entries of tfhe, tfhe-fft, tfhe-ntt, pulp or rayon, the toolchain, or the computation's code change, and before each release. The release manifest ([BA-24](Base_Architecture.md#ba-24-signed-release-manifest)) lists only builds that passed.
10. **Self-test before attesting.** Core-API before it posts a tally, and `verify-tally`, `attest-tally` and `verify` before they report or attest, recompute a small built-in vector of point 9 and compare its digests. On a difference they stop, report the CPU, whether it is listed and the build, and neither post nor attest. A verifier on an unlisted or misconfigured platform (for example a VM passing through the host's AVX2 while running an unpatched build) thus fails visibly before the election instead of withholding a matching attestation.
11. **❓ If a platform that must be supported cannot reproduce the reference bytes**, this ADR picks no fallback. The owner decides between FEAS-03's other options, both **Proposed**:
    - **Option 2:** verifiers attest the counted list and their own tally hash, and the decryption window opens for any tally that *q* verifiers matched. It still needs agreement among those verifiers, so verifiers of one platform can attest while others cannot.
    - **Option 3:** research an equality check of two tallies that does not need equal bytes.
12. **❓ Open, for the owner:**
    - **AVX2 as the canonical kernel level** (about 4× faster): its bytes differ from the scalar ones, so it is a new computation version, not a row of the list. It needs a second AVX2 CPU (Intel and AMD) and an AVX-512 CPU capped to AVX2 to agree first.
    - **Lazy carries** (`smart_add_parallelized` and one final propagation; the sum 3–5× faster): also a new computation version; needs a cross-machine run first.
    - **GPU** and **aarch64** (for example Apple Silicon verifiers) join through point 6 if they match. Nothing suggests the CUDA backend does; aarch64 with scalar kernels should, but is untested.

## Consequences

- **Positive:**
  - Attestation by hash ([BA-22](Base_Architecture.md#ba-22-tally-attestations)) keeps working; no protocol or contract change.
  - Core-API ships on the platform that was checked, where the scalar kernels are the CPU's own choice, not only the patch's.
  - Any party with an x86-64 host can recompute the tally in an x86-64-v2-AES VM, independent of its core count and SIMD features.
  - The list grows by evidence alone: a tested CPU or GPU is added without a new decision.
  - Divergence is caught by CI before a release and by the self-test before an election, not by a failed attestation at Finishing.
- **Negative:**
  - Only listed platforms are expected to match. Today that is one CPU model, checked on one VM whose host CPU is unknown.
  - Verifiers on unlisted hardware (bare-metal AVX2 machines, Apple Silicon, ARM servers, GPUs) need a VM with the listed CPU model or a new row first.
  - Scalar kernels are about 3–5× slower than AVX2, and the propagated sum is the slowest variant. On `ci-runner-8` the measured run took 14.1 s per ballot of 4 entries (8 threads); for 10,000 such ballots the report extrapolates roughly 40 core-hours on the laptop for Core, and again for each verifier ([report §8](../reviews/2026-10-20-tally-determinism.md#8-timings-feas-04)). This weighs on [FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-04-verification-cost-is-multiplied-across-parties) and the verifier target of [BA-09](Base_Architecture.md#ba-09-proof-setting-and-performance-targets).
  - The computation relies on an experimental TFHE-rs feature and on a patched pulp, which every TFHE-rs upgrade must re-check.
- **Follow-ups:**
  - The open items of point 12.
  - Record the host CPU of the x86-64-v2-AES runner, and add a second, physically different host with the same CPU model.
  - Ask Zama for a supported way to pin the FFT plan and the kernel level, and to choose the carry algorithm without the pool size.
  - Re-run the check with the production parameter set ([BA-06](Base_Architecture.md#ba-06-threshold-key-backend)).

## Implementation impact

- **Docs and requirements:**
  - [Ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework): [BT-06] points to the report and this ADR; §1.5 with **[BT-15]** (the canonical computation) and **[BT-16]** (the self-test); new §1.6 with the platform list and **[BT-17]** (Core-API and verifiers on a listed platform).
  - [Threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations) step 4 and the last item of §6; [src/Design.md §6, §9 and §13](../../src/Design.md#6-background-workers) (the Tally worker's tree and pools, the platform); [wasm/Design.md §9](../../wasm/Design.md#9-local-use-rayshomar-cli) (`verify-tally`).
  - [Overview §12.1](../overview.md#121-abbreviations): *FFT*, *SIMD* and *x86-64-v2-AES*.
  - Status lines of BA-04 and BA-22.
- **Built code affected:** none. The research harness in `research/tally-determinism/` stays as it is.
- **Migration:** none; no tally has been computed yet.
- **Criticality:** security-critical. A wrong or non-canonical tally either blocks every attestation (the attempt fails) or lets a tally be attested that honest verifiers cannot check (S7). The reference digests are the conformance vectors and land first.
- **Order:**
  - **#24 (M1-5), tally task:** implement `tally/v1` in the `protocol` crate (points 1–8): the pinned features, the patched pulp, one-thread pools and the tree. Add the reference digests in `test-vectors/` and the platform CI job on the x86-64-v2-AES runner (point 9), FHE-heavy, outside the default pipeline. Tests cite [BT-06] and [BT-15].
  - **#42 (M4-4), Tally worker:** run the computation of #24 in one-thread pools, ballots and tree nodes in parallel, leaves in counted-list order. Run the self-test before `postTally` ([BT-16]). The deployment docs state the x86-64-v2-AES CPU model ([BT-17]).
  - **#45 (M5-3), verifier commands:** `verify-tally`, `attest-tally` and `verify` use the same code and the self-test, report whether the platform is listed, and refuse on a difference ([BT-15], [BT-16], [BT-17]). The release manifest lists only checked builds.

## Related

- [Tally-determinism report](../reviews/2026-10-20-tally-determinism.md), [review FEAS-03 and FEAS-04](../reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact), [research harness](../../research/tally-determinism/README.md)
- [BA-04](Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-05](Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-09](Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-24](Base_Architecture.md#ba-24-signed-release-manifest)
- [Ballot types](../protocols/ballot-types.md), [threshold decryption](../protocols/threshold-decryption.md)
- Issues #21, #24, #42, #45, #81, #82
