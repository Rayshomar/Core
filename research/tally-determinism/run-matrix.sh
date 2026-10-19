#!/usr/bin/env bash
# Runs the default matrix on this machine and compares it with other machines' results.
# See README.md. Environment: BUILD (results label, default "default"), FEATURES (cargo
# features, e.g. "force-fft-dif4"), NO_DEFAULT_FEATURES=1, N, L, W, SEED.
set -euo pipefail
cd "$(dirname "$0")"

build="${BUILD:-default}"
args=(--release)
[[ -n "${NO_DEFAULT_FEATURES:-}" ]] && args+=(--no-default-features)
[[ -n "${FEATURES:-}" ]] && args+=(--features "$FEATURES")
cargo build "${args[@]}"

bin=target/release/tally-determinism
out="results/$(cat /proc/sys/kernel/hostname)/$build"
mkdir -p "$out"
common=(--seed "${SEED:-1}" --n "${N:-16}" --l "${L:-4}" --w "${W:-16}")

matrix=()
for order in sequential tree rayon; do
  for threads in 1 4 0; do
    matrix+=("--pbs classic --order $order --threads $threads")
  done
done
matrix+=("--pbs classic --order sequential --carry lazy --threads 1")
for det in on off; do
  for threads in 1 0; do
    matrix+=("--pbs multibit --deterministic-pbs $det --order sequential --threads $threads")
  done
done

for m in "${matrix[@]}"; do
  # shellcheck disable=SC2086 # $m is a list of flags
  name=$(echo $m | tr -d '-' | tr ' ' '_')
  # shellcheck disable=SC2086
  "$bin" run "${common[@]}" $m --out "$out/$name.json"
done

echo "== same knobs on every machine/build with results under results/*/$build"
for f in "$out"/*.json; do
  name=$(basename "$f")
  same=(results/*/"$build"/"$name")
  if ((${#same[@]} > 1)); then
    echo "$name: $("$bin" compare "${same[@]}" | tail -1 || true)"
  fi
done
