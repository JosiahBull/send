#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"

toolchain=nightly-2026-12-08
target=${1:-$(rustc "+$toolchain" --print host-tuple)}
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../../target/inprocess}"
export CARGO_PROFILE_RELEASE_PANIC=immediate-abort

# An explicit target keeps these flags off build scripts.
export RUSTFLAGS="-Z location-detail=none"
case "$target" in
    *-apple-darwin)
        export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
        RUSTFLAGS="$RUSTFLAGS -C force-unwind-tables=no"
        ;;
    *-unknown-linux-gnu) RUSTFLAGS="$RUSTFLAGS -C force-unwind-tables=no" ;;
    *-win7-windows-gnu) ;;
    *) echo "Unsupported system TLS build target: $target" >&2; exit 1 ;;
esac
exec cargo "+$toolchain" -Z build-std=std,panic_abort -Z build-std-features= \
    -Z panic-immediate-abort build --locked --release --target "$target"
