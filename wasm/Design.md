# Plan: WASM Modules for Rayshomar-Core

## Context

Rayshomar-Core currently runs as a single-crate Rust/axum server doing server-side FHE (tfhe 1.8.1) for encrypted voting. The goal is to extend it with three client-facing WASM modules so browsers can perform encryption, participate in DKG (Distributed Key Generation), and perform partial decryption — all using the same tfhe scheme as the server. The server will serve the compiled `.wasm` + JS glue files via tower-http's ServeDir.

---

## Step 1: Convert Root to a Cargo Workspace

Replace the current root `Cargo.toml` with a workspace manifest. Move `src/` into a new `rayshomar-core/` sub-crate.

**New root `Cargo.toml`:**
```toml
[workspace]
members = [
    "rayshomar-core",
    "wasm/encryption",
    "wasm/dkg",
    "wasm/partial-decrypt",
]
resolver = "2"   # required for mixed native/wasm32 targets

[workspace.dependencies]
serde        = { version = "1.0.229", features = ["derive"] }
serde_json   = "1.0.151"
wasm-bindgen = "0.2"
js-sys       = "0.3"
getrandom    = { version = "0.2", features = ["js"] }
```

**Directory layout after move:**
```
Rayshomar-Core/
├── Cargo.toml              ← workspace manifest (replaces current)
├── Makefile                ← NEW: wasm-pack build orchestration
├── rayshomar-core/
│   ├── Cargo.toml          ← NEW: server crate manifest (was root Cargo.toml)
│   └── src/                ← current src/ moved here
├── wasm/
│   ├── encryption/         ← NEW crate
│   ├── dkg/                ← NEW crate
│   └── partial-decrypt/    ← NEW crate
└── wasm-dist/              ← gitignored; wasm-pack output
    ├── encryption/
    ├── dkg/
    └── partial-decrypt/
```

---

## Step 2: Update `rayshomar-core/Cargo.toml`

All existing deps carry over; add two new ones:
```toml
bincode    = "1"       # make explicit — currently only transitive via tfhe
tower-http = { version = "0.6", features = ["fs"] }   # for ServeDir
```

Keep `tfhe` with `zk-pok` feature — the server needs it for `CompactPkeCrs` / `ProvenCompactCiphertextList`.

---

## Step 3: Add ServeDir to `rayshomar-core/src/routes.rs`

Only functional code change in the server crate. Add after the existing routes:
```rust
use tower_http::services::ServeDir;

// inside create_router():
.nest_service(
    "/wasm",
    ServeDir::new("wasm-dist").append_index_html_on_directories(false),
)
```

Served paths:
- `GET /wasm/encryption/wasm_encryption_bg.wasm` + `wasm_encryption.js`
- `GET /wasm/dkg/wasm_dkg_bg.wasm` + `wasm_dkg.js`
- `GET /wasm/partial_decrypt/wasm_partial_decrypt_bg.wasm` + `wasm_partial_decrypt.js`

---

## Step 4: Create the Three WASM Crates

Each crate has `crate-type = ["cdylib", "rlib"]`. Key constraint: **all WASM crates must use `tfhe` with `features = ["boolean", "shortint", "integer", "wasm"]` and must NOT include `zk-pok`** — that feature uses AVX2 intrinsics incompatible with `wasm32-unknown-unknown`.

Each crate also needs `getrandom = { workspace = true }` (the `js` feature activates the browser-compatible RNG backend that tfhe uses internally).

### wasm/encryption/Cargo.toml
```toml
[dependencies]
wasm-bindgen = { workspace = true }
js-sys       = { workspace = true }
serde        = { workspace = true }
getrandom    = { workspace = true }
bincode      = "1"
tfhe         = { version = "1.8.1", features = ["boolean", "shortint", "integer", "wasm"] }

[target.'cfg(target_arch = "wasm32")'.dependencies]
console_error_panic_hook = "0.1"
```

**API surface (`wasm/encryption/src/lib.rs`):**
```rust
// Encrypts a slice of u8 vote values using the server's CompactPublicKey.
// Input:  public_key_bytes (bincode-serialized CompactPublicKey from /get_keys)
//         votes (&[u8])
// Output: bincode-serialized CompactCiphertextList → submit to /verify_vote
#[wasm_bindgen]
pub fn encrypt_votes(public_key_bytes: &[u8], votes: &[u8]) -> Result<Vec<u8>, JsValue>
```

Note: without `zk-pok`, the output is a `CompactCiphertextList` (no ZK proof). The server's existing `test_vote` handler accepts this. A new `verify_vote_no_proof` endpoint may be needed for production use.

### wasm/dkg/Cargo.toml
Add `sharks = "0.5"` (pure-Rust Shamir's Secret Sharing, no_std-compatible).

**API surface (`wasm/dkg/src/lib.rs`):**
```rust
// Splits a bincode-serialized ClientKey into `total_shares` Shamir shares
// with the given `threshold`. Returns a JS Array of Uint8Arrays.
#[wasm_bindgen]
pub fn split_key(client_key_bytes: &[u8], threshold: u8, total_shares: usize)
    -> Result<js_sys::Array, JsValue>

// Reconstructs a ClientKey from a JS Array of Uint8Array shares.
// The threshold used here must match the one used in split_key.
#[wasm_bindgen]
pub fn recover_key(shares_array: js_sys::Array) -> Result<Vec<u8>, JsValue>
```

DKG protocol: the tfhe `ClientKey` is serialized to bytes with bincode, then split over the byte array using Shamir. Each authority receives one share. Reconstruction happens in JS using `recover_key` before calling `decrypt_sum`.

### wasm/partial-decrypt/Cargo.toml
Same deps as dkg (tfhe wasm + sharks).

**API surface (`wasm/partial-decrypt/src/lib.rs`):**
```rust
// Decrypts a bincode-serialized Vec<Option<FheUint8>> (the cipher_sum from the server)
// using a reconstructed ClientKey. Returns JSON-encoded Vec<u8> of plaintext tallies.
#[wasm_bindgen]
pub fn decrypt_sum(client_key_bytes: &[u8], cipher_sum_bytes: &[u8]) -> Result<String, JsValue>
```

This is the client-side equivalent of the server's `decrypt_sum` handler. The threshold protocol is in the JS layer: collect enough shares → call `recover_key` from wasm-dkg → call `decrypt_sum` here.

---

## Step 5: Makefile

```makefile
.PHONY: all wasm wasm-encryption wasm-dkg wasm-partial-decrypt server clean

all: wasm server

wasm: wasm-encryption wasm-dkg wasm-partial-decrypt

wasm-encryption:
	wasm-pack build wasm/encryption --target web --release --out-dir ../../wasm-dist/encryption

wasm-dkg:
	wasm-pack build wasm/dkg --target web --release --out-dir ../../wasm-dist/dkg

wasm-partial-decrypt:
	wasm-pack build wasm/partial-decrypt --target web --release --out-dir ../../wasm-dist/partial-decrypt

server:
	cargo build --release -p rayshomar-core

clean:
	cargo clean
	rm -rf wasm-dist/
```

Use `--dev` instead of `--release` during development — tfhe release WASM builds take 20–40 min on first compile.

---

## Step 6: Dockerfile Update

Build WASM on the host in CI/CD and copy the output into the image:
```dockerfile
COPY target/release/rayshomar-core /app/rayshomar-cryptoapi
COPY wasm-dist/ /app/wasm-dist/
```

Use an absolute path in ServeDir to be safe: `ServeDir::new("/app/wasm-dist")` or ensure the server's working directory is `/app`.

---

## Step 7: Prerequisites & `.gitignore`

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
```

Add to `.gitignore`:
```
/wasm-dist/
wasm/*/pkg/
```

---

## Dependency Compatibility Matrix

| Feature | `rayshomar-core` | WASM crates |
|---|---|---|
| `boolean`, `shortint`, `integer` | yes | yes |
| `zk-pok` | **yes** (required for `CompactPkeCrs`) | **NO** (AVX2, wasm32 incompatible) |
| `wasm` | not needed | **yes** (required) |
| `getrandom/js` | not needed | **yes** (required for RNG in browser) |

`resolver = "2"` in the workspace Cargo.toml ensures Cargo does NOT unify feature flags across crates built for different targets.

---

## Critical Files

| File | Change |
|---|---|
| `Cargo.toml` | Full replacement: workspace manifest |
| `rayshomar-core/Cargo.toml` | New file (was root Cargo.toml + `tower-http`, `bincode` added) |
| `rayshomar-core/src/routes.rs` | Add `nest_service("/wasm", ServeDir::new(...))` |
| `wasm/encryption/src/lib.rs` | New: `encrypt_votes` wasm-bindgen export |
| `wasm/dkg/src/lib.rs` | New: `split_key` + `recover_key` wasm-bindgen exports |
| `wasm/partial-decrypt/src/lib.rs` | New: `decrypt_sum` wasm-bindgen export |
| `Makefile` | New: wasm-pack build targets |
| `Dockerfile` | Add `COPY wasm-dist/ /app/wasm-dist/` |

---

## Verification

1. `cargo build -p rayshomar-core` — server compiles cleanly after workspace restructure
2. `wasm-pack build wasm/encryption --target web --dev` — encryption WASM builds without errors (verify no `zk-pok` symbols leak in)
3. `wasm-pack build wasm/dkg --target web --dev` — DKG WASM builds
4. `wasm-pack build wasm/partial-decrypt --target web --dev` — partial decrypt WASM builds
5. `cargo run -p rayshomar-core` — server starts; `curl http://localhost:4591/wasm/encryption/wasm_encryption_bg.wasm` returns binary with correct `Content-Type: application/wasm`
6. Browser smoke test: load the JS glue, call `version()` from wasm-encryption, confirm it returns without panicking

---

## Known Pitfalls

- **`sharks` on Nexus proxy**: if not mirrored, vendor it with `cargo vendor` or substitute `vsss-rs` (more actively maintained Shamir SSS crate).
- **`wasm-bindgen` version mismatch**: wasm-pack installs its own `wasm-bindgen-cli`; the crate version in `Cargo.toml` must match. Pin `wasm-bindgen = "0.2.92"` if the proxy has a specific version.
- **`bincode` version**: must be `"1"` (not `"2"`) to match the format the server writes — the wire format changed completely in v2.
- **`wasm-opt` binary**: `[package.metadata.wasm-pack.profile.release] wasm-opt = ["-Oz"]` requires binaryen installed. Omit if not available on the build machine.
