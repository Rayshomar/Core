# WASM Modules

How to build the client-side modules. **Design:** [Design.md](Design.md). **Function reference:** rustdoc, which also ends up in the generated TypeScript `.d.ts` files.

The native client and key-holder agent are described in the [CLI design](../cli/Design.md).

> The DKG crate supports a native development ceremony. Browser packaging follows the setup in [Design.md §8](Design.md#8-building-and-serving).

## Requirements
```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
```

## Build (intended)
```bash
# browser build of one module (use --dev while iterating: TFHE-rs release builds for WASM are slow)
wasm-pack build wasm/encryption --target web --release --out-dir ../../wasm-dist/encryption

# Node.js build for tests
wasm-pack build wasm/encryption --target nodejs --dev

# native unit tests of the module logic
cargo test -p encryption
```

Build output goes to `wasm-dist/` (git-ignored). Core-API serves it and publishes each artifact's SHA-256 digest.

## Native development ceremony

```bash
cargo test -p dkg --test envelope_conformance
cargo test -p decryption --release --features insecure-dev --test threshold_conformance
cargo build -p rayshomar-core --features insecure-dev
```

The optimized test profile runs the TFHE ceremony locally. The backend is for development and tests under [BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend). Build release artifacts with default features and run `scripts/release-features.sh` from the repo root.
