"""Start or restart the project's unified API."""

import argparse
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = ROOT / "release/.state"
ENV_FILE = STATE_DIR / "fresh-dev.env"
START_COMMAND = ["bash", str(ROOT / "release/start_all.sh")]
_READY_PATHS = {
    "/v1/algorithm/genca",
    "/api/v1/identity-bindings",
    "/api/v1/identity-bindings/query",
    "/api/v1/identity-attributes/history",
    "/api/v1/attribute-keys/history",
}


def active(port):
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            args = (entry / "cmdline").read_bytes().split(b"\0")
            if b"uvicorn" not in args or b"release.management_api:app" not in args:
                continue
            if (entry / "cwd").resolve() != ROOT:
                continue
            configured = int(args[args.index(b"--port") + 1]) if b"--port" in args else 8000
            if configured != port:
                continue
            env = dict(
                os.fsdecode(item).split("=", 1)
                for item in (entry / "environ").read_bytes().split(b"\0")
                if b"=" in item
            )
            found.append((int(entry.name), env))
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    if len(found) > 1:
        raise RuntimeError("Multiple project services match this port")
    return found[0] if found else None


def stop_service(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def start_service(env, log_path, *, background=False):
    host = env.get("HOST") or "127.0.0.1"
    probe_host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    port = int(env.get("PORT") or 8000)
    log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with log_path.open("a") as log:
        log_path.chmod(0o600)
        process = subprocess.Popen(
            START_COMMAND, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=background,
        )
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Unified API exited with status {process.returncode}. Log: {log_path}")
            connection = HTTPConnection(probe_host, port, timeout=1)
            try:
                connection.request("GET", "/openapi.json")
                with connection.getresponse() as response:
                    if response.status == 200:
                        schema = json.load(response)
                        if isinstance(schema, dict) and _READY_PATHS.issubset(schema.get("paths", {}) or {}):
                            return process
            except (OSError, HTTPException, ValueError):
                pass
            finally:
                connection.close()
            time.sleep(0.3)
        raise RuntimeError(f"Unified API startup timed out. Log: {log_path}")
    except BaseException:
        stop_service(process)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--background", action="store_true")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    current = active(args.port)
    env = dict(os.environ)
    if current:
        pid, previous_env = current
        env.update(previous_env)
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 30
        stat = Path("/proc", str(pid), "stat")
        while True:
            try:
                if stat.read_text().rsplit(")", 1)[1].split()[0] == "Z":
                    break
            except FileNotFoundError:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Previous unified API is still running (pid {pid})")
            time.sleep(0.2)
    elif ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            if line.startswith("export "):
                assignment, = shlex.split(line[7:])
                name, value = assignment.split("=", 1)
                env[name] = value
    env.update(PORT=str(args.port), PYTHONDONTWRITEBYTECODE="1")

    if not args.background:
        os.chdir(ROOT)
        os.execvpe(START_COMMAND[0], START_COMMAND, env)

    directory = STATE_DIR / "service"
    log_path = directory / "unified.log"
    process = start_service(env, log_path, background=True)
    try:
        metadata_path = directory / "process.json"
        with os.fdopen(os.open(metadata_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as output:
            json.dump({"pid": process.pid, "port": args.port, "log": str(log_path)}, output)
    except BaseException:
        stop_service(process)
        raise
    print(f"UNIFIED_SERVICE_RESTART_OK pid={process.pid}")
    print(f"Log: {log_path}")


if __name__ == "__main__":
    main()
