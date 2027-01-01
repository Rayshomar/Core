#!/bin/sh
set -eu

# Use the same CPU profile as tally-platform. Core independently enforces [BT-17].
if grep -qwE 'avx|avx2|fma|avx512f' /proc/cpuinfo || ! grep -qw aes /proc/cpuinfo; then
    echo 'Demo 1 needs the Linux x86-64-v2-AES VM described in ballot types §1.6.' >&2
    exit 1
fi
export SQLX_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_OPT_LEVEL=3
cargo build --locked -p rayshomar-core -p rayshomar-cli --features insecure-dev
export PATH="${CARGO_TARGET_DIR:-$PWD/target}/debug:$PATH"
python3 -u scripts/no-chain/election.py
