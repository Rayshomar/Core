#!/bin/sh
# Fails if a workspace crate's normal (non-dev) dependencies enable a feature that must never be
# in a release build: protocol's `test-keys` (a full ClientKey, P3) or an `insecure-dev` key
# backend (BA-06). Review M1-4-07; CI job `release-features`.
#
# `--workspace` unifies the features of every member, a superset of what each release binary
# (Core-API, rayshomar-cli, the WASM modules) builds with on its own. Pass --features to
# check additional release feature selections against the same forbidden list.
set -eu

# The package's resolved feature list includes command-line selections even when the tree has
# no dependency edge labelled with the feature (for example, a directly selected workspace root).
tree=$(cargo tree --workspace --edges normal,build --target all --prefix none --format '{p}|{f}|' "$@")
found=$(printf '%s\n' "$tree" | awk -F '|' '
    NF >= 3 && $(NF-1) ~ /(^|,)(test-keys|insecure-dev[^,]*)(,|$)/ { print $1 ": " $(NF-1) }
' | sort -u)
if [ -n "$found" ]; then
    echo "Release builds would enable test-only features:" >&2
    echo "$found" >&2
    echo "Which crate enables it: cargo tree --workspace -e features,no-dev -i <crate>" >&2
    exit 1
fi
echo "No test-only features in release builds."
