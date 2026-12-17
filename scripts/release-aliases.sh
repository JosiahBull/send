#!/usr/bin/env bash
set -euo pipefail

version=${1:?usage: release-aliases.sh X.Y.Z}
minor=${version%.*}

# Publish rolling tags only for the highest stable version on main in each channel.
# Older releases can still publish their versioned images, including on reruns.
git tag --merged origin/main --list 'v[0-9]*' --sort=-version:refname |
  awk -v current="v$version" -v channel="v$minor." -v minor="$minor" '
    /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ {
      if (!latest) latest = $0
      if (!latest_minor && index($0, channel) == 1) latest_minor = $0
    }
    END {
      if (latest == current) print "latest"
      if (latest_minor == current) print minor
    }
  '
