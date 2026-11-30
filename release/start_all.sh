#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/fabric-network/.venv/bin/python3}"

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "Python 环境不存在：$PYTHON_BIN" >&2
  exit 1
fi
cd "$ROOT_DIR"
export PYTHONPATH="$ROOT_DIR/fabric-network${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
export DACF_DATA_DIR="${DACF_DATA_DIR:-$ROOT_DIR/release/.state/dacf-service}"
mkdir -p "$DACF_DATA_DIR"

exec "$PYTHON_BIN" -m uvicorn release.management_api:app \
  --host "${HOST:-127.0.0.1}" \
  --port "${PORT:-8000}" \
  --workers 1
