# Vendored crates

Patched copies of crates.io crates, wired through `[patch.crates-io]` in the root `Cargo.toml`. They are not workspace members (`exclude`), so `cargo fmt`, clippy and the tests leave them alone.

## `pulp-0.22.2`

pulp 0.22.2 as published on crates.io, with **one change**: on x86 and x86-64 with the `std` feature, `feature_detected!` in `src/core_arch/mod.rs` always returns `false` instead of asking `is_x86_feature_detected!`.

**Why:** the canonical tally `tally/v1` must give the same bytes on every machine ([ADR-0071](../docs/adr/0071-canonical-tally-computation.md) point 4, [ballot types §1.5](../docs/protocols/ballot-types.md#15-canonical-computation)). tfhe-fft, tfhe-ntt and TFHE-rs's own pulp code pick AVX2 or AVX-512 kernels when pulp detects them at run time, and those kernels give other bytes than the scalar ones. With the patch pulp detects no SIMD level, so every x86-64 CPU runs the scalar kernels, as the x86-64-v2-AES platform does unpatched. It is the `TD_SIMD=scalar` build of the [tally-determinism research](../research/tally-determinism/README.md), which matched across machines.

The version must be the one `Cargo.lock` resolves for TFHE-rs (`cargo update -p pulp --precise 0.22.2`). A TFHE-rs upgrade that needs another pulp version needs a new patched copy and a new pass of the tally platform check (CONTRIBUTING.md, CI job `tally-platform`). Remove the patch once TFHE-rs offers a switch for the kernel level.
