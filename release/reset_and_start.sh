#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

printf 'Sudo access is needed to remove root-owned Fabric CA archives.\n'
sudo -v

python3 release/setup_fresh_dev.py --reset --manual-init --purge-previous-state
exec python3 release/restart_service.py --background
