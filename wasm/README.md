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

## Interface integration and no-chain demo

Use an isolated test origin, Node.js 22+, a current Chromium browser and a
[no-chain Core](../cli/README.md) with the development DKG backend. Run the
build above in a clean distribution directory. From the repository root:

```bash
node wasm/demo/sign.mjs dev-1
node --test wasm/demo/release.test.mjs
export WASM_DIST_DIR="$PWD/wasm-dist" WASM_TRUST=development
cargo build -p rayshomar-cli
cargo run -p rayshomar-core --features insecure-dev
```

Set both variables on **Core** before Starting. The demo key is public and
works only in debug builds. Use a new version after rebuilding. A native-only
no-chain deployment can omit both variables and has no browser artifacts or
pins. Keep the same release available for all active browser elections.
A changed release blocks recovery between freeze and initialization.

1. Use Main to create a no-chain single-choice election and list a voter.
   Save the returned attempt UUID. Issue a voter registration token while
   Ready. Set `RAYSHOMAR_BOARD_TOKEN` to a Main API bearer in the relay's
   environment. Obtain the operator address independently.
2. In another terminal run the command below. Open
   [the loopback page](http://127.0.0.1:4780), register with the voter token
   and a fresh test passphrase, and leave the tab open. The relay expects
   Core at `http://127.0.0.1:4591`. Only the public key and proof leave the
   browser during credential registration. The tab holds the sealed key.

   ```bash
   CLI=target/debug/rayshomar-cli node wasm/demo/server.mjs "$ATTEMPT" "$OPERATOR"
   ```

3. Complete authority registration, start the attempt and run the
   [native DKG ceremony](../cli/README.md). Once voting opens, enter a
   candidate number (1 means the first candidate) and the same passphrase.
   The CLI checks the signed board, membership and input commitments.
   The worker encrypts and signs locally. Copy the receipt to `vote.json`
   and check it independently. The signed entry hash identifies the
   append on a no-chain board. Verification may still be pending.

   ```bash
   target/debug/rayshomar-cli check-ballot --attempt "$ATTEMPT" --operator "$OPERATOR" --receipt vote.json
   ```

### Loading modules from Main

Keep Main credentials server-side as in [the relay](demo/server.mjs).
See Core's Swagger UI at `/docs` for the authenticated manifest and versioned
file routes. The manifest response wraps the signed object and a list of
detached Ed25519 signatures in lowercase hex. Verify canonical JSON against
an independent trust list. The development signer covers the JS and WASM
artifacts, including worker helpers. For release trust, `WASM_TRUST` is
JSON with `threshold` and `keys` (distinct 32-byte public keys in lowercase
hex). Core checks the `cli` and `agent` files in release manifests too.
Reproducible release publishing is tracked in #65.

Serve COOP and COEP as in the browser test. Before Starting, registration
uses the trusted manifest. For voting, compare every artifact name and
SHA-256 with the verified board configuration. Use the board digest as
`fetch` integrity metadata for every script and WASM download, including
nested imports. [The loader](demo/release.mjs) shows how to use the checked
bytes without a second network load. The HTTP Content-Digest header alone
does not establish trust. This local demo trusts its relay and is for test
elections only.

## Native development ceremony

```bash
cargo test -p dkg --test envelope_conformance
cargo test -p decryption --release --features insecure-dev --test threshold_conformance
cargo build -p rayshomar-core --features insecure-dev
```

The optimized test profile runs the TFHE ceremony locally. The backend is for development and tests under [BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend). Build release artifacts with default features and run `scripts/release-features.sh` from the repo root.
