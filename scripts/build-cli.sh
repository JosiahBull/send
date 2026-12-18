#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

toolchain=nightly-2026-12-08
if [[ $# -gt 0 ]]; then
    target=$1
    shift
else
    case "$(uname -s):$(uname -m)" in
        Darwin:arm64) target=aarch64-apple-darwin ;;
        Darwin:x86_64) target=x86_64-apple-darwin ;;
        Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-musl ;;
        Linux:x86_64) target=x86_64-unknown-linux-musl ;;
        MINGW*:*|MSYS*:*) target=x86_64-win7-windows-gnu ;;
        *) echo "Specify a Rust target as the first argument." >&2; exit 1 ;;
    esac
fi

case "$target" in
    *-apple-darwin) export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}" ;;
    *-unknown-linux-musl)
        # Rustup supplies the target's static musl library and startup objects.
        rustup target add --toolchain "$toolchain" "$target"
        ;;
    *-win7-windows-gnu) ;;
    *) echo "Unsupported CLI target: $target" >&2; exit 1 ;;
esac

export CARGO_PROFILE_CLI_PANIC=immediate-abort
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Z fmt-debug=none -Z location-detail=none"
if [[ $target != *-windows-gnu ]]; then
    RUSTFLAGS="$RUSTFLAGS -C force-unwind-tables=no"
fi
exec cargo "+$toolchain" \
    -Z build-std=core,alloc \
    -Z build-std-features= \
    -Z panic-immediate-abort \
    build --locked --profile cli -p send --target "$target" "$@"
