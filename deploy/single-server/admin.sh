#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="data-fence-admin:local"
HOST_UID="${SUDO_UID:-$(id -u)}"
HOST_GID="${SUDO_GID:-$(id -g)}"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 setup [setup_fresh_dev.py arguments...] | chaincode-upgrade" >&2
  exit 2
fi

ACTION="$1"
shift
case "$ACTION" in
  setup)
    COMMAND=(python3 "$ROOT_DIR/release/setup_fresh_dev.py" "$@")
    ;;
  chaincode-upgrade)
    COMMAND=(bash "$ROOT_DIR/fabric-network/scripts/deploy_chaincode.sh" "$@")
    ;;
  *)
    echo "Unsupported administration action: $ACTION" >&2
    exit 2
    ;;
esac

DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
fi

if ! "${DOCKER[@]}" image inspect "$IMAGE" >/dev/null 2>&1; then
  "${DOCKER[@]}" build \
    --file "$ROOT_DIR/deploy/single-server/admin.Dockerfile" \
    --tag "$IMAGE" \
    "$ROOT_DIR"
fi

exec "${DOCKER[@]}" run --rm \
  --network host \
  --user 0:0 \
  --volume /var/run/docker.sock:/var/run/docker.sock \
  --volume "$ROOT_DIR:$ROOT_DIR" \
  --workdir "$ROOT_DIR" \
  --env "HOST_UID=$HOST_UID" \
  --env "HOST_GID=$HOST_GID" \
  "$IMAGE" \
  "${COMMAND[@]}"
