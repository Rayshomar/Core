#!/bin/sh
# Fails if a workspace crate's normal (non-dev) dependencies enable a feature that must never be
# in a release build: protocol's `test-keys` (a full ClientKey, P3) or an `insecure-dev` key
# backend (BA-06). Review M1-4-07; CI job `release-features`.
#
# `--workspace` unifies the features of every member, a superset of what each release binary
# (Core-API, rayshomar-cli, the WASM modules) builds with on its own.
set -eu

tree=$(cargo tree --workspace --edges features,no-dev --target all --prefix none)
found=$(printf '%s\n' "$tree" | grep -E 'feature "(test-keys|insecure-dev[^"]*)"' | sort -u || true)
if [ -n "$found" ]; then
    echo "Release builds would enable test-only features:" >&2
    echo "$found" >&2
    echo "Which crate enables it: cargo tree --workspace -e features,no-dev -i <crate>" >&2
    exit 1
fi
echo "No test-only features in release builds."
