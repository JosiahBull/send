#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# The CLI reports errors with Display. Panic and Debug metadata can be omitted.
export CARGO_PROFILE_CLI_PANIC=immediate-abort
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C force-unwind-tables=no -Z fmt-debug=none -Z location-detail=none"
exec cargo +nightly-2026-12-08 \
    -Z build-std=std,panic_abort \
    -Z build-std-features= \
    -Z panic-immediate-abort \
    build --locked --profile cli -p send "$@"
