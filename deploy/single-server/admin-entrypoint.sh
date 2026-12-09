#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
  echo "No administration command was provided." >&2
  exit 2
fi

host_uid="${HOST_UID:?HOST_UID is required}"
host_gid="${HOST_GID:?HOST_GID is required}"
socket_gid="$(stat -c '%g' /var/run/docker.sock)"

host_group="$(awk -F: -v gid="$host_gid" '$3 == gid { print $1; exit }' /etc/group)"
if [ -z "$host_group" ]; then
  host_group="hostgroup_${host_gid}"
  addgroup -g "$host_gid" "$host_group"
fi

admin_user="$(awk -F: -v uid="$host_uid" '$3 == uid { print $1; exit }' /etc/passwd)"
if [ -z "$admin_user" ]; then
  admin_user="hostuser_${host_uid}"
  adduser -D -u "$host_uid" -G "$host_group" "$admin_user"
fi

docker_group="$(awk -F: -v gid="$socket_gid" '$3 == gid { print $1; exit }' /etc/group)"
if [ -z "$docker_group" ]; then
  docker_group="dockergroup_${socket_gid}"
  addgroup -g "$socket_gid" "$docker_group"
fi
addgroup "$admin_user" "$docker_group" >/dev/null 2>&1 || true

export HOME=/tmp
export DATA_FENCE_UID="$host_uid"
export DATA_FENCE_GID="$host_gid"
exec su-exec "$admin_user:$docker_group" "$@"
