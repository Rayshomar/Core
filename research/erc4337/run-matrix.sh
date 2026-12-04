#!/usr/bin/env bash
set -euo pipefail

# Run once per chain, bundler and EntryPoint fixture (addresses in environment).
CASE_ID=C5-near node runner.mjs
CASE_ID=C5-expired node runner.mjs
for count in 4 16 64; do
  CASE_ID=C1-staked SEND_COUNT="$count" SIGNER_KEY_OFFSET="$count" RESULTS_DIR="${RESULTS_DIR:-results/local}/C1-staked-$count" node runner.mjs
  CASE_ID=C1-unstaked SEND_COUNT="$count" SIGNER_KEY_OFFSET="$count" RESULTS_DIR="${RESULTS_DIR:-results/local}/C1-unstaked-$count" node runner.mjs
done
CASE_ID=C2-staked node runner.mjs
CASE_ID=C2-unstaked node runner.mjs
CASE_ID=C3-precompile node runner.mjs
CASE_ID=C3-native SIGNATURE_KIND=1 node runner.mjs
CASE_ID=C3-fallback SIGNATURE_KIND=1 node runner.mjs
CASE_ID=C3-webauthn SIGNATURE_KIND=2 node runner.mjs
for size in 18674 28890 65536 98304 131072; do
  CASE_ID=C4 PAYLOAD_BYTES="$size" RESULTS_DIR="${RESULTS_DIR:-results/local}/C4-$size" node runner.mjs
done
