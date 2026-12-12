#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
exec bash "$ROOT_DIR/deploy/single-server/run-lifecycle.sh" chaincode-upgrade --docker
