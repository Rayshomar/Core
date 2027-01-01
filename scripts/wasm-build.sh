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
python3 scripts/wasm-pools.py
cd wasm-dist
export LC_ALL=C
find . -type f \( -name '*.wasm' -o -name '*.js' -o -name '*.ts' -o -name package.json \) -print > files.tmp
sort files.tmp | xargs -d '\n' sha256sum > SHA256SUMS
rm files.tmp
sha256sum -c SHA256SUMS
