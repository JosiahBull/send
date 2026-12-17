#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --help || $# -gt 1 ]]; then
    echo "Usage: install-server.sh [install-directory]"
    [[ $# -le 1 ]]
    exit
fi

case "$(uname -s):$(uname -m)" in
    Linux:x86_64) target=x86_64-unknown-linux-gnu ;;
    Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-gnu ;;
    Darwin:x86_64) target=x86_64-apple-darwin ;;
    Darwin:arm64) target=aarch64-apple-darwin ;;
    *) echo "Send Server is unavailable for $(uname -sm)." >&2; exit 1 ;;
esac

install_dir=${1:-"$HOME/.local/bin"}
archive="send-server-$target.tar.gz"
release=https://github.com/JosiahBull/send/releases/latest/download
tmp_dir=$(mktemp -d)
trap 'rm -r -- "$tmp_dir"' EXIT

cd "$tmp_dir"
for asset in "$archive" "$archive.sha256"; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --output "$asset" "$release/$asset"
done

read -r expected _ < "$archive.sha256"
if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$archive")
else
    actual=$(shasum -a 256 "$archive")
fi
if [[ ${actual%% *} != "$expected" ]]; then
    echo "Checksum mismatch for $archive." >&2
    exit 1
fi

tar -xOzf "$archive" send-server > server-bin
cd - >/dev/null
mkdir -p -- "$install_dir"
install -m 755 -- "$tmp_dir/server-bin" "$install_dir/send-server"
printf 'Installed %s\n' "$install_dir/send-server"
