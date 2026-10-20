#!/usr/bin/env bash
# Runs the matrix on this machine and compares it with other machines' results.
# See README.md. Environment: MACHINE (results label, default the hostname), BUILD (build
# label, default "default"), MATRIX (full | quick, default full), REPEAT (runs per cell,
# default 2), FEATURES (cargo features, e.g. "force-fft-dif4"), NO_DEFAULT_FEATURES=1,
# RUSTFLAGS, RESUME=1 (skip existing reports), PULP_PATCH=1 with TD_SIMD (v3 | scalar, caps
# pulp's SIMD detection), N, L, W, SEED.
set -euo pipefail
cd "$(dirname "$0")"

build="${BUILD:-default}"
args=(--release)
[[ -n "${NO_DEFAULT_FEATURES:-}" ]] && args+=(--no-default-features)
[[ -n "${FEATURES:-}" ]] && args+=(--features "$FEATURES")
target=target
if [[ -n "${PULP_PATCH:-}" ]]; then
  # A copy of pulp whose run-time feature detection also asks TD_SIMD: tfhe-fft (and tfhe-ntt,
  # tfhe's own pulp code) then pick the AVX2 or scalar kernels on a CPU with more.
  src=$(cargo metadata --format-version 1 | grep -o '"manifest_path":"[^"]*/pulp-0\.22\.2/Cargo\.toml"' | cut -d'"' -f4)
  pulp="$PWD/target/pulp-0.22.2-td-simd"
  mkdir -p target && rm -rf "$pulp" && cp -r "$(dirname "$src")" "$pulp" && chmod -R u+w "$pulp"
  sed -i 's/::std::is_x86_feature_detected!(\$feature)/($crate::__td_simd_allows($feature) \&\& ::std::is_x86_feature_detected!($feature))/' "$pulp/src/core_arch/mod.rs"
  grep -q __td_simd_allows "$pulp/src/core_arch/mod.rs"
  cat >>"$pulp/src/lib.rs" <<'EOF'

/// tally-determinism research patch: `TD_SIMD=v3` hides AVX-512, `TD_SIMD=scalar` every x86 feature.
#[cfg(feature = "std")]
#[doc(hidden)]
pub fn __td_simd_allows(feature: &str) -> bool {
    static CAP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    match CAP.get_or_init(|| std::env::var("TD_SIMD").unwrap_or_default()).as_str() {
        "scalar" => false,
        "v3" => !feature.starts_with("avx512"),
        _ => true,
    }
}
EOF
  target=target/pulp-patch
  # The patch rewrites pulp's Cargo.lock entry; keep the committed lock.
  cp Cargo.lock target/Cargo.lock.orig
  trap 'cp target/Cargo.lock.orig Cargo.lock' EXIT
  args+=(--target-dir "$target" --config "patch.crates-io.pulp.path='$pulp'")
fi
cargo build "${args[@]}"
[[ -n "${PULP_PATCH:-}" ]] && cp target/Cargo.lock.orig Cargo.lock

bin=$target/release/tally-determinism
out="results/${MACHINE:-$(cat /proc/sys/kernel/hostname)}/$build"
mkdir -p "$out"
common=(--seed "${SEED:-1}" --n "${N:-32}" --l "${L:-4}" --w "${W:-16}")

matrix=()
if [[ "${MATRIX:-full}" == full ]]; then
  for order in sequential tree rayon; do
    for threads in 1 2 0; do
      matrix+=("--pbs classic --order $order --threads $threads")
    done
  done
  for order in sequential tree rayon; do
    matrix+=("--pbs classic --order $order --carry lazy --threads 0")
  done
  matrix+=("--pbs classic --deterministic-pbs off --order sequential --threads 0")
  matrix+=("--pbs classic --deterministic-pbs off --order rayon --threads 0")
  for det in on off; do
    for threads in 1 0; do
      matrix+=("--pbs multibit --deterministic-pbs $det --order sequential --threads $threads")
    done
  done
  matrix+=("--pbs multibit --deterministic-pbs off --order rayon --threads 0")
else
  matrix+=("--pbs classic --order sequential --threads 0")
  matrix+=("--pbs classic --order tree --threads 2")
  matrix+=("--pbs classic --order rayon --threads 0")
  matrix+=("--pbs multibit --deterministic-pbs on --order sequential --threads 0")
fi

for m in "${matrix[@]}"; do
  # shellcheck disable=SC2086 # $m is a list of flags
  name=$(echo $m | tr -d '-' | tr ' ' '_')
  for r in $(seq "${REPEAT:-2}"); do
    [[ -n "${RESUME:-}" && -f "$out/${name}_r$r.json" ]] && continue
    # shellcheck disable=SC2086
    "$bin" run "${common[@]}" $m --out "$out/${name}_r$r.json"
  done
done

echo "== same knobs on every machine/build with results under results/*/$build"
for f in "$out"/*.json; do
  name=$(basename "$f")
  same=(results/*/"$build"/"$name")
  if ((${#same[@]} > 1)); then
    echo "$name: $("$bin" compare "${same[@]}" | tail -1 || true)"
  fi
done
