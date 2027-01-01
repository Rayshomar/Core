#!/bin/sh
# Development artifacts only. Run from the workspace root with the pinned CLI tools on PATH.
set -eu
for module in signing encryption dkg decryption; do
    for target in web nodejs; do
        out="wasm-dist/$module/$target"
        wasm-pack build "wasm/$module" --mode no-install --dev --target "$target" \
            --out-dir "../../$out" -- --locked
        test -s "$out/${module}_bg.wasm"
        test -s "$out/$module.js"
        test -s "$out/$module.d.ts"
    done
done
cd wasm-dist
LC_ALL=C
export LC_ALL
sha256sum */*/*.wasm */*/*.js */*/*.ts */*/package.json > SHA256SUMS
sha256sum -c SHA256SUMS
