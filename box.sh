#!/usr/bin/env bash
# Download PHP, curl and the C library from the latest release of Phox-PHP/components:
#   ./box.sh 8.5             into .build/box, where phox looks for them
#   ./box.sh 7.4 /tmp/box
set -euo pipefail
from="${COMPONENTS:-https://github.com/Phox-PHP/components/releases/latest/download}"
box="${2:-$(dirname "$0")/.build/box}"
files="$(mktemp -d)" && trap 'rm -rf "$files"' EXIT
curl -sSfL -o "$files/index.json" "$from/index.json"
for name in libc curl "php-$1"; do
  found="$(jq -er --arg name "$name" '.components[$name] // empty | "\(.file) \(.sha256)"' "$files/index.json")" || {
    echo "there is no $name, only: $(jq -r '.components | keys | join(" ")' "$files/index.json")" >&2
    exit 1
  }
  read -r file sha256 <<< "$found"
  curl -sSfL -o "$files/$name" "$from/$file"
  echo "$sha256  $files/$name" | sha256sum -c --quiet
  echo "$file"
done
mkdir -p "$box"
for name in libc curl "php-$1"; do tar xzf "$files/$name" -C "$box"; done
