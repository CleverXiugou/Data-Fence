#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <fabric-tool> [arguments...]" >&2
  exit 2
fi

TOOL="$1"
shift
case "$TOOL" in
  peer|configtxgen|cryptogen|osnadmin|fabric-ca-client) ;;
  *) echo "Unsupported Fabric tool: $TOOL" >&2; exit 2 ;;
esac

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
TOOLS_IMAGE="${FABRIC_TOOLS_IMAGE:-data-fence-fabric-tools:2.5.16-amd64}"
CA_IMAGE="${FABRIC_CA_IMAGE:-data-fence-fabric-ca:1.5.21-amd64}"

if [[ "$TOOL" == "fabric-ca-client" ]]; then
  IMAGE="$CA_IMAGE"
else
  IMAGE="$TOOLS_IMAGE"
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Required Docker image is missing: $IMAGE" >&2
  exit 1
fi

rewrite_project_path() {
  local value="$1"
  local remainder
  if [[ "$value" == "$PROJECT_ROOT" ]]; then
    printf '/workspace'
  elif [[ "$value" == "$PROJECT_ROOT/"* ]]; then
    remainder="${value#"$PROJECT_ROOT/"}"
    printf '/workspace/%s' "$remainder"
  elif [[ "$value" == *"=$PROJECT_ROOT/"* ]]; then
    remainder="${value#*"$PROJECT_ROOT/"}"
    printf '%s/workspace/%s' "${value%%"$PROJECT_ROOT/"*}" "$remainder"
  else
    printf '%s' "$value"
  fi
}

CONTAINER_ENV=()
while IFS= read -r name; do
  case "$name" in
    FABRIC_*|CORE_PEER_*)
      value="$(rewrite_project_path "${!name}")"
      CONTAINER_ENV+=(--env "$name=$value")
      ;;
  esac
done < <(compgen -e)

CONTAINER_ARGS=()
for argument in "$@"; do
  CONTAINER_ARGS+=("$(rewrite_project_path "$argument")")
done

exec docker run --rm --platform linux/amd64 \
  --network host \
  --add-host peer0.org1.example.com:127.0.0.1 \
  --user "$(id -u):$(id -g)" \
  --volume "$PROJECT_ROOT:/workspace" \
  --workdir /workspace \
  --env HOME=/tmp \
  "${CONTAINER_ENV[@]}" \
  --entrypoint /bin/sh \
  "$IMAGE" \
  -c 'umask 077; exec "$@"' sh "$TOOL" "${CONTAINER_ARGS[@]}"
