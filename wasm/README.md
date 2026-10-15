# WASM Modules

How to build the client-side modules. **Design:** [Design.md](Design.md). **Function reference:** rustdoc, which also ends up in the generated TypeScript `.d.ts` files.

> No module is implemented yet. The commands below describe the intended setup ([Design.md §8](Design.md#8-building-and-serving)).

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
