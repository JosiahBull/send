# Refresh SQLx metadata against a freshly migrated scratch database.
codegen:
    #!/usr/bin/env bash
    set -euo pipefail
    scratch="$(mktemp -d)"
    export DATABASE_URL="sqlite://$scratch/send.sqlite"
    export SQLX_OFFLINE=false
    trap 'sqlx database drop -y; rmdir "$scratch"' EXIT
    sqlx database create
    sqlx migrate run --source crates/database/migrations
    cargo sqlx prepare --workspace -- --locked --all-targets --all-features

# Run formatting.
format:
    cargo fmt --all

# Run the same Rust tests as CI.
test:
    SQLX_OFFLINE=true cargo test --locked --workspace --all-features

# Update the insta snapshots
update-snapshots:
    @cargo insta test
    @cargo insta accept

# Build the local container.
docker-build:
    docker build --tag send:local .

default:
    @just --list
