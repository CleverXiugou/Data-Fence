#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
exec python3 -B "$ROOT_DIR/release/setup_fresh_dev.py" --clean-fabric "$@"
