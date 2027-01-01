#!/bin/sh
set -eu
compose() {
    docker compose -p "rayshomar-demo-$$" -f scripts/no-chain/compose.yaml "$@"
}
trap 'compose down --volumes' EXIT
compose up --exit-code-from core-api
