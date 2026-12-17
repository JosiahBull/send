#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT
export DATABASE_URL="sqlite://$scratch/send.sqlite"
export SQLX_OFFLINE=false

cargo sqlx database create
cargo sqlx migrate run --source crates/database/migrations
cargo sqlx prepare --workspace -- --locked --all-targets --all-features
