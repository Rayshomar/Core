#!/bin/sh
set -eu
# The prepared image may already contain these tools. Otherwise install the
# x86_64 Linux releases, matching wasm-bindgen to Cargo.lock.
install_tool() {
    if command -v "$1" >/dev/null; then return; fi
    archive="$1-$2-x86_64-unknown-linux-musl.tar.gz"
    curl -fsSL --retry 3 "https://github.com/wasm-bindgen/$1/releases/download/$2/$archive" -o "$archive"
    echo "$3  $archive" | sha256sum -c -
    tar xzf "$archive" --strip-components=1 -C /usr/local/bin --wildcards '*/wasm-*'
}
install_tool wasm-bindgen 0.2.129 82d12bb940e2d4e72e0d5605387fc1b8ca179044e012b620f0ce4e7440e8320e
install_tool wasm-pack v0.15.2 2de6f571dc0dcaa5e141930310b2ac63be16d93712f74897c110399a16203adf
if ! command -v chromedriver >/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends chromium-driver
fi
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --locked --target wasm32-unknown-unknown -p signing --test browser
sh scripts/wasm-build.sh
