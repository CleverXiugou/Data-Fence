#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
LIFECYCLE="$ROOT_DIR/deploy/single-server/lifecycle.py"
if [[ "$2" == --hybrid ]]; then
  exec python3 -B "$LIFECYCLE" "$@"
fi

IMAGE=data-fence-admin:amd64
DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
fi

if ! "${DOCKER[@]}" image inspect "$IMAGE" >/dev/null 2>&1; then
  "${DOCKER[@]}" build --platform linux/amd64 \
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
  --env "DATA_FENCE_UID=${SUDO_UID:-$(id -u)}" \
  --env "DATA_FENCE_GID=${SUDO_GID:-$(id -g)}" \
  --env DOCKER_CONFIG=/tmp/.docker \
  --entrypoint /bin/sh \
  "$IMAGE" -ec '
    socket_gid=$(stat -c %g /var/run/docker.sock)
    exec su-exec "$DATA_FENCE_UID:$socket_gid" "$@"
  ' sh python3 -B "$LIFECYCLE" "$@"
