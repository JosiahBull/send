#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

export SQLX_OFFLINE=true
exec cargo test --locked --workspace --all-features "$@"
