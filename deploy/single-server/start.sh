#!/usr/bin/env bash
set -Eeuo pipefail

if (( $# > 1 )) || [[ ${1:---docker} != --docker && ${1:---docker} != --hybrid ]]; then
  printf 'Usage: %s [--docker|--hybrid]\n' "$0" >&2
  exit 2
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/run-lifecycle.sh" start "${1:---docker}"
