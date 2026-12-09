#!/usr/bin/env bash
set -euo pipefail

SERVER_IP="${DATA_FENCE_SERVER_IP:-219.228.135.118}"
SERVER_USER="${DEPLOY_USER:-eric}"
REMOTE_ROOT="${REMOTE_PROJECT_ROOT:-/home/eric/Data-Fence}"
PACKAGE_NAME="data-fence-docker-deploy.tar.gz"
IMAGE_ARCHIVE_NAME="data-fence-images.tar"
IMAGE_NAME="data-fence-api:local"
ADMIN_IMAGE="data-fence-admin:local"
TOOLS_IMAGE="hyperledger/fabric-tools:2.5.16"
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
PACKAGE_PATH="${TMPDIR:-/tmp}/$PACKAGE_NAME"
IMAGE_ARCHIVE="${TMPDIR:-/tmp}/$IMAGE_ARCHIVE_NAME"
TARGET="$SERVER_USER@$SERVER_IP"
trap 'rm -f "$PACKAGE_PATH" "$IMAGE_ARCHIVE"' EXIT

IMAGE_PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE_NAME")"
if [[ "$IMAGE_PLATFORM" != "linux/amd64" ]]; then
    echo "Expected local image $IMAGE_NAME to be linux/amd64, got $IMAGE_PLATFORM" >&2
    exit 1
fi

if ! docker image inspect "$TOOLS_IMAGE" >/dev/null 2>&1; then
    docker pull "$TOOLS_IMAGE"
fi

docker build \
    --file "$PROJECT_ROOT/deploy/single-server/admin.Dockerfile" \
    --tag "$ADMIN_IMAGE" \
    "$PROJECT_ROOT"

docker image save --output "$IMAGE_ARCHIVE" "$IMAGE_NAME" "$ADMIN_IMAGE" "$TOOLS_IMAGE"

tar -czf "$PACKAGE_PATH" \
    --exclude='./.git' \
    --exclude='./.venv' \
    --exclude='./fabric-network/.venv' \
    --exclude='./fabric-network/organizations' \
    --exclude='./fabric-network/channel-artifacts' \
    --exclude='./fabric-network/.state' \
    --exclude='./release/.state' \
    --exclude='*/__pycache__' \
    --exclude='./.pytest_cache' \
    -C "$PROJECT_ROOT" .

echo "Uploading Docker deployment source to $TARGET"
scp "$PACKAGE_PATH" "$IMAGE_ARCHIVE" "$TARGET:/tmp/"

remote_command="set -euo pipefail; test -d '$REMOTE_ROOT/fabric-network/organizations'; test -f '$REMOTE_ROOT/fabric-network/channel-artifacts/mychannel.block'; test -f '$REMOTE_ROOT/release/.state/fresh-dev.env'; docker image load --input '/tmp/$IMAGE_ARCHIVE_NAME'; tar -xzf '/tmp/$PACKAGE_NAME' -C '$REMOTE_ROOT'; cd '$REMOTE_ROOT'; source release/.state/fresh-dev.env; case \"\$DACF_DATA_DIR\" in '$REMOTE_ROOT'/*) export DACF_DATA_DIR_HOST=\"\$DACF_DATA_DIR\" ;; *) echo 'Unexpected DACF_DATA_DIR in fresh-dev.env' >&2; exit 1 ;; esac; export DATA_FENCE_UID=\$(id -u) DATA_FENCE_GID=\$(id -g); sudo systemctl disable dacf-api.service >/dev/null 2>&1 || true; sudo systemctl stop dacf-api.service || true; sudo systemctl disable dacf-fabric.service >/dev/null 2>&1 || true; sudo systemctl stop dacf-fabric.service || true; docker stop data-fence-api >/dev/null 2>&1 || true; docker compose --project-name fabric-mvp --file fabric-network/docker-compose.yaml --file deploy/single-server/docker-compose.api.yaml up -d; curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8000/health; docker compose --project-name fabric-mvp --file fabric-network/docker-compose.yaml --file deploy/single-server/docker-compose.api.yaml ps"

echo "Uploading the Docker images and moving the complete runtime into Docker on $SERVER_IP"
ssh -t "$TARGET" "bash -lc $(printf '%q' "$remote_command")"

echo "Docker deployment complete. API: http://$SERVER_IP:8000"
