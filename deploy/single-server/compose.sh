#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="$ROOT_DIR/release/.state/fresh-dev.env"

if [[ ! -r "$ENV_FILE" ]]; then
  echo "Initialized Data-Fence environment file is missing: $ENV_FILE" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

export DATA_FENCE_UID="$(id -u)"
export DATA_FENCE_GID="$(id -g)"
export DACF_DATA_DIR_HOST="${DACF_DATA_DIR:?DACF_DATA_DIR is missing from $ENV_FILE}"

exec docker compose \
  --project-name fabric-mvp \
  --file "$ROOT_DIR/fabric-network/docker-compose.yaml" \
  --file "$ROOT_DIR/deploy/single-server/docker-compose.api.yaml" \
  "$@"
