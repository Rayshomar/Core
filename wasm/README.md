# WASM Modules

How to build the client-side modules. **Design:** [Design.md](Design.md). **Function reference:** rustdoc, which also ends up in the generated TypeScript `.d.ts` files.

The native client and key-holder agent are described in the [CLI design](../cli/Design.md).

> The DKG crate supports a native development ceremony. Browser packaging follows the setup in [Design.md §8](Design.md#8-building-and-serving).

## Build and test

Run from the repository root with Python 3, Chromium and its matching ChromeDriver on PATH.
The Linux CI script can also install the tools on x86-64 Debian. CI caches the
verified CLI archives and Debian packages in `.cache/wasm-tools/`. A prepared
runner image can provide the pinned CLIs, Chromium and ChromeDriver directly.

```bash
rustup target add wasm32-unknown-unknown
rustup component add rust-src
cargo install --locked wasm-bindgen-cli --version 0.2.129
cargo install --locked wasm-pack --version 0.15.2
cargo test -p signing
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --locked --target wasm32-unknown-unknown -p signing --test browser
sh scripts/wasm-build.sh
(cd wasm-dist && sha256sum -c SHA256SUMS)
cargo test --locked -p encryption --features browser-tests --test browser_proof -- --nocapture
```

Each crate produces web and Node.js packages under `wasm-dist/<module>/<target>/`.
See `signing/web/signing.d.ts` for the local-key API. Store only the sealed SSK,
clear the host passphrase buffer after use and call `free()` on the unlocked handle.
Key-holder operations stay native (BA-08). The development checksums do not
authorize release or BBSC pinning (BA-24).

## Browser proof test

The last test launches the [test page](encryption/tests/wasm/index.html) on two
local origins. It signs a synthetic two-candidate vote in each mode and verifies
the returned request with Core's native proof and credential checks. Use
`DRIVER=msedgedriver` for Edge or `PYTHON` to select a Python executable.

The isolated origin sends `Cross-Origin-Opener-Policy: same-origin` and
`Cross-Origin-Embedder-Policy: require-corp`. Its Rayon build needs atomic
memory operations in the standard library. [The build script](../scripts/wasm-pools.py)
enables Cargo's unstable build-std for that command only with the workspace
compiler. The other origin serves the matching `/coordinator.js` service worker.
Serve the whole output tree, including the generated snippets, over HTTPS or
localhost. See [pool.js](encryption/pool.js) for initialization.

To measure on another device, set `PROOF_PAGE` to a new absolute directory
when running the last test. Serve that directory at the root of a dedicated
HTTPS origin with or without the headers above. Record device, browser, mode,
proof time and total time from the page. Total time includes loading the test
fixture, local signing and binding checks. Only the synthetic public fixture
is exported. Use a separate origin from production elections.

## Native development ceremony

```bash
cargo test -p dkg --test envelope_conformance
cargo test -p decryption --release --features insecure-dev --test threshold_conformance
cargo build -p rayshomar-core --features insecure-dev
```

The optimized test profile runs the TFHE ceremony locally. The backend is for development and tests under [BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend). Build release artifacts with default features and run `scripts/release-features.sh` from the repo root.
