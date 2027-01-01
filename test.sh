#!/usr/bin/env bash
# Run all tests with every PHP in the latest release of Phox-PHP/components, or with these:
#   ./test.sh 7.4 8.5
#   ./test.sh list       only says which there are
# The database tests need a server, see tests/database.rs.
set -euo pipefail
cd "$(dirname "$0")"
from="${COMPONENTS:-https://github.com/Phox-PHP/components/releases/latest/download}"
released() {
  curl -sSfL "$from/index.json" | jq -r '.components | keys[] | select(startswith("php-")) | ltrimstr("php-")'
}
[ "${1:-}" != list ] || { released; exit; }
# shellcheck disable=SC2046
[ $# -gt 0 ] || set -- $(released)
ignored=()
[ -z "${PHOX_TEST_DB:-}" ] || ignored=(--include-ignored)
for php; do
  echo "== PHP $php"
  ./box.sh "$php" ".build/boxes/$php"
  PHOX_BOX="$PWD/.build/boxes/$php" cargo test --release --locked -- "${ignored[@]}"
done
