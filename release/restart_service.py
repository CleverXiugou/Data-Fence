"""Start or restart the unified API through its Docker Compose service."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / "release/.state/fresh-dev.env"
COMPOSE_HELPER = ROOT / "deploy/single-server/compose.sh"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--background", action="store_true", help="accepted for compatibility; Docker runs detached")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if args.port != 8000:
        parser.error("The Docker API service listens on port 8000")

    subprocess.run(["bash", str(COMPOSE_HELPER), "up", "-d", "data_fence_api"], cwd=ROOT, check=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            with urlopen("http://127.0.0.1:8000/health", timeout=2) as response:
                if response.status == 200:
                    print("UNIFIED_SERVICE_RESTART_OK container=data-fence-api")
                    return
        except (OSError, URLError):
            time.sleep(0.5)

    subprocess.run(["docker", "logs", "--tail", "80", "data-fence-api"], cwd=ROOT, check=False)
    raise SystemExit("Docker API did not become healthy within 60 seconds")


if __name__ == "__main__":
    main()
