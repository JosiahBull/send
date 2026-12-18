#!/usr/bin/env bash
set -euo pipefail

# All commands run from the workspace root in CI and in the release workflow.
version=$(awk '
    /^\[/{ in_package = $0 == "[workspace.package]" }
    in_package && /^version[[:space:]]*=/ { split($0, parts, "\""); print parts[2]; exit }
' Cargo.toml)
if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "::error::Expected a stable X.Y.Z version under [workspace.package] in Cargo.toml" >&2
    exit 1
fi
if [[ ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_NAME:-} != "v$version" ]]; then
    echo "::error::Tag ${GITHUB_REF_NAME:-} must match workspace version v$version" >&2
    exit 1
fi
