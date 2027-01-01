#!/bin/sh
set -eu
cache="$PWD/.cache/wasm-tools"
mkdir -p "$cache/archives/partial"
# The prepared image may already contain these tools. Otherwise install the
# x86_64 Linux releases, matching wasm-bindgen to Cargo.lock.
install_tool() {
    if command -v "$1" >/dev/null; then return; fi
    name="$1-$2-x86_64-unknown-linux-musl.tar.gz"
    archive="$cache/$name"
    if ! echo "$3  $archive" | sha256sum -c --status; then
        curl -fsSL --retry 3 "https://github.com/wasm-bindgen/$1/releases/download/$2/$name" -o "$archive"
        echo "$3  $archive" | sha256sum -c -
    fi
    tar xzf "$archive" --strip-components=1 -C /usr/local/bin --wildcards '*/wasm-*'
}
install_tool wasm-bindgen 0.2.129 82d12bb940e2d4e72e0d5605387fc1b8ca179044e012b620f0ce4e7440e8320e
install_tool wasm-pack v0.15.2 2de6f571dc0dcaa5e141930310b2ac63be16d93712f74897c110399a16203adf
if ! command -v chromedriver >/dev/null; then
    apt-get update
    apt-get -o Dir::Cache::archives="$cache/archives" install -y --no-install-recommends chromium-driver
fi
# The isolated GitLab job runs as root. Only load the local test harness.
if [ "${GITLAB_CI:-}" = true ] && [ "$(id -u)" = 0 ]; then
    mkdir -p target
    export WASM_BINDGEN_TEST_WEBDRIVER_JSON="$PWD/target/wasm-webdriver.json"
    printf '%s\n' '{"goog:chromeOptions":{"args":["--no-sandbox"]}}' > "$WASM_BINDGEN_TEST_WEBDRIVER_JSON"
fi
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --locked --target wasm32-unknown-unknown -p signing --test browser
sh scripts/wasm-build.sh
