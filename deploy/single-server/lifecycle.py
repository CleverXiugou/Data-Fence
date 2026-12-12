"""Control the single-server deployment in Docker or with a local API."""

from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
NETWORK = ROOT / "fabric-network"
NETWORK_STATE = NETWORK / ".state"
STATE = ROOT / "release/.state"
ENV_FILE = STATE / "fresh-dev.env"
LOCK_FILE = STATE / "fabric-operation.lock"
LOCAL_API_PID_FILE = STATE / "local-api.pid"
LOCAL_API_LOG = STATE / "local-api.log"
API_HOST = "127.0.0.1"
API_PORT = 8000
FABRIC_SERVICES = ("ca_org1", "orderer", "peer0_org1")
CHAINCODE_SERVICE = "data_fence_contract"
DOCKER_FABRIC_SERVICES = (*FABRIC_SERVICES, CHAINCODE_SERVICE)
CHAINCODE_NAME = "data-fence-contract"
# Increment this when changing the chaincode implementation to trigger an on-ledger upgrade.
CHAINCODE_VERSION = "1.0"
CHAINCODE_IMAGE = "data-fence-contract:amd64"
CHANNEL_BLOCK = NETWORK / "channel-artifacts/mychannel.block"
FABRIC_COMPOSE = NETWORK / "docker-compose.yaml"
CHAINCODE_MARKER = NETWORK_STATE / "chaincode.json"
COMPOSE = [
    "docker", "compose", "--project-name", "data-fence",
    "--file", FABRIC_COMPOSE,
    "--file", ROOT / "deploy/single-server/docker-compose.api.yaml",
]
LEDGER_VOLUMES = {
    "data-fence-orderer-data", "data-fence-peer0-org1-data",
    "data-fence-identity-binding-data",
}
FABRIC_IMAGE_SOURCES = {
    "data-fence-fabric-ca:1.5.21-amd64": "hyperledger/fabric-ca:1.5.21",
    "data-fence-fabric-tools:2.5.16-amd64": "hyperledger/fabric-tools:2.5.16",
    "data-fence-fabric-orderer:2.5.16-amd64": "hyperledger/fabric-orderer:2.5.16",
    "data-fence-fabric-peer:2.5.16-amd64": "hyperledger/fabric-peer:2.5.16",
    "data-fence-fabric-ccenv:2.5-amd64": "hyperledger/fabric-ccenv:2.5",
    "data-fence-fabric-baseos:2.5-amd64": "hyperledger/fabric-baseos:2.5",
}
ADMIN_IMAGE = "data-fence-admin:amd64"


def run(command, *, env=None, capture=False):
    return subprocess.run(
        [str(argument) for argument in command], cwd=ROOT, env=env, check=True,
        text=True, stdout=subprocess.PIPE if capture else None,
    ).stdout


def ensure_fabric_images():
    for target, source in FABRIC_IMAGE_SOURCES.items():
        architecture = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Architecture}}", target],
            capture_output=True, text=True,
        )
        if architecture.returncode != 0 or architecture.stdout.strip() != "amd64":
            run(["docker", "pull", "--platform", "linux/amd64", source])
            run(["docker", "tag", source, target])
            actual = run(
                ["docker", "image", "inspect", "--format", "{{.Architecture}}", target],
                capture=True,
            ).strip()
            if actual != "amd64":
                raise RuntimeError(f"Expected linux/amd64 image for {target}, found {actual}")
        subprocess.run(["docker", "image", "rm", source], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ensure_admin_image():
    if subprocess.run(
        ["docker", "image", "inspect", ADMIN_IMAGE],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode:
        run([
            "docker", "build", "--platform", "linux/amd64", "--file",
            ROOT / "deploy/single-server/admin.Dockerfile", "--tag", ADMIN_IMAGE, ROOT,
        ])


def project_path(path):
    path = Path(path)
    resolved = path.resolve()
    if not resolved.is_relative_to(ROOT) or resolved == ROOT:
        raise RuntimeError(f"State path is outside this deployment: {path}")
    return path


def deployment_env(action):
    data_dir = STATE / "dacf-service"
    # Reuse the data directory written by the previous deployment script.
    if action != "stop" and project_path(ENV_FILE).is_file():
        for line in ENV_FILE.read_text().splitlines():
            if line.startswith("export DACF_DATA_DIR="):
                raw = line.removeprefix("export DACF_DATA_DIR=")
                [data_dir] = shlex.split(raw)
                data_dir = Path(data_dir)
                break
        else:
            raise RuntimeError(f"DACF_DATA_DIR is missing from {ENV_FILE}")
    data_dir = project_path(data_dir)
    if not data_dir.resolve().is_relative_to(STATE.resolve()) or data_dir.resolve() == STATE.resolve():
        raise RuntimeError(f"DACF data directory is outside release/.state: {data_dir}")
    if action == "start" and ENV_FILE.is_file() and not data_dir.is_dir():
        raise RuntimeError(f"The saved DACF data directory is missing: {data_dir}")
    env = dict(
        os.environ,
        DATA_FENCE_UID=os.environ.get("DATA_FENCE_UID", str(os.getuid())),
        DATA_FENCE_GID=os.environ.get("DATA_FENCE_GID", str(os.getgid())),
        DACF_DATA_DIR_HOST=str(data_dir),
    )
    if CHAINCODE_MARKER.is_file():
        marker = json.loads(CHAINCODE_MARKER.read_text())
        if marker.get("package_type") == "ccaas" and marker.get("version") == CHAINCODE_VERSION:
            env["CHAINCODE_ID"] = marker["package_id"]
        else:
            env["CHAINCODE_ID"] = "pending"
    else:
        env["CHAINCODE_ID"] = "pending"
    return env


def verify_project():
    containers = run(
        ["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=data-fence"],
        capture=True,
    ).split()
    for container in containers:
        [details] = json.loads(run(["docker", "inspect", container], capture=True))
        labels = details["Config"]["Labels"] or {}
        paths = labels.get("com.docker.compose.project.config_files", "").split(",")
        if str(FABRIC_COMPOSE) not in paths:
            raise RuntimeError("Docker project data-fence is owned by another checkout.")


def chaincode_containers():
    names = run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture=True).splitlines()
    for name in names:
        if not name.startswith(("dev-peer0.org1.example.com-identity-binding_",
                                "dev-peer0.org1.example.com-data-fence-contract_")):
            continue
        [container] = json.loads(run(["docker", "inspect", name], capture=True))
        networks = container["NetworkSettings"]["Networks"]
        # The Peer can launch its chaincode in host mode.
        uses_host = (
            container["HostConfig"]["NetworkMode"] == "host"
            and "-peer.address=127.0.0.1:17052" in (container["Config"]["Cmd"] or [])
            and (container["Config"]["Labels"] or {}).get("org.hyperledger.fabric.chaincode.type") == "GOLANG"
        )
        if "data-fence-network" in networks or uses_host:
            yield container


def remove_legacy_chaincode_containers():
    candidates = list(chaincode_containers())
    old_compose_container = subprocess.run(
        ["docker", "inspect", "data-fence-identity-binding"],
        capture_output=True, text=True,
    )
    if old_compose_container.returncode == 0:
        candidates.extend(json.loads(old_compose_container.stdout))
    for container in candidates:
        labels = container["Config"]["Labels"] or {}
        is_old_compose_service = (
            container["Name"].lstrip("/") == "data-fence-identity-binding"
            and labels.get("com.docker.compose.project") == "data-fence"
        )
        if (labels.get("org.hyperledger.fabric.chaincode.type") != "GOLANG"
                and not is_old_compose_service):
            continue
        if container["State"]["Running"]:
            run(["docker", "stop", container["Id"]])
        run(["docker", "rm", container["Id"]])


def local_api_pid():
    """Read the PID only while Uvicorn holds the inherited file lock."""
    try:
        with project_path(LOCAL_API_PID_FILE).open("r") as pid_file:
            try:
                fcntl.flock(pid_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return int(pid_file.read())
    except FileNotFoundError:
        pass
    return None


def stop_local_api():
    pid = local_api_pid()
    if pid is not None:
        try:
            descriptor = os.pidfd_open(pid)
        except ProcessLookupError:
            descriptor = None
        if descriptor is not None:
            try:
                if local_api_pid() == pid:
                    try:
                        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    if not select.select([descriptor], [], [], 30)[0]:
                        raise RuntimeError(f"Uvicorn did not stop. Check {LOCAL_API_LOG}.")
            finally:
                os.close(descriptor)
    LOCAL_API_PID_FILE.unlink(missing_ok=True)


def stop(env, hybrid):
    if hybrid:
        stop_local_api()
        run(COMPOSE + ["stop", *DOCKER_FABRIC_SERVICES], env=env)
    else:
        run(COMPOSE + ["stop"], env=env)
    for container in chaincode_containers():
        if container["State"]["Running"]:
            run(["docker", "stop", container["Id"]])
    project_containers = run(
        ["docker", "ps", "-q", "--filter", "label=com.docker.compose.project=data-fence"],
        capture=True,
    ).split()
    for container in project_containers:
        run(["docker", "stop", container])
    print("Data-Fence services stopped.", flush=True)


def remove_state(path, cleanup_image):
    project_path(path)
    if path.is_symlink():
        path.unlink()
    elif path.is_dir():
        try:
            shutil.rmtree(path)
        except PermissionError:
            # Fabric CA creates some files as root.
            run([
                "docker", "run", "--rm", "--network", "none", "--user", "0:0",
                "--volume", f"{ROOT}:/workspace", "--entrypoint", "/bin/sh", cleanup_image,
                "-c", 'rm -rf -- "$1"', "sh", f"/workspace/{path.relative_to(ROOT)}",
            ])
    else:
        path.unlink(missing_ok=True)


def reset(env, hybrid):
    # Reject namesake volumes before removing anything.
    volumes = set(run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines())
    for volume in volumes & LEDGER_VOLUMES:
        [info] = json.loads(run(["docker", "volume", "inspect", volume], capture=True))
        owner = (info.get("Labels") or {}).get("com.docker.compose.project")
        if owner not in (None, "data-fence"):
            raise RuntimeError(f"Unexpected owner for Docker volume {volume}")
    stop(env, hybrid)
    with ExitStack() as api_locks:
        locks = {
            project_path(data_dir / ".api.lock").resolve()
            for data_dir in (STATE / "dacf-service", Path(env["DACF_DATA_DIR_HOST"]))
        }
        for lock_path in locks:
            if lock_path.is_file():
                lock = api_locks.enter_context(lock_path.open("r"))
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise RuntimeError("Stop the API using this DACF data directory before resetting.") from error
        if hybrid:
            ensure_admin_image()
        reset_data(env, ADMIN_IMAGE)
    start_command = "start.sh --hybrid" if hybrid else "start.sh"
    print(f"Business data deleted. Run {start_command} to start a fresh deployment.", flush=True)


def reset_data(env, cleanup_image):
    for container in chaincode_containers():
        run(["docker", "rm", container["Id"]])
    run(COMPOSE + ["down", "--volumes", "--remove-orphans"], env=env)
    remaining = run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines()
    for volume in LEDGER_VOLUMES.intersection(remaining):
        run(["docker", "volume", "rm", volume])
    remaining = run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines()
    if LEDGER_VOLUMES.intersection(remaining):
        raise RuntimeError("Fabric ledger volumes could not be removed.")

    for path in (NETWORK / "organizations", NETWORK / "channel-artifacts", NETWORK_STATE):
        remove_state(path, cleanup_image)
    for path in STATE.iterdir():
        if path != LOCK_FILE:
            remove_state(path, cleanup_image)


def deploy_chaincode(run_dir, env):
    org = NETWORK / "organizations/peerOrganizations/org1.example.com"
    peer_env = dict(env, FABRIC_CFG_PATH="/etc/hyperledger/fabric", CORE_PEER_TLS_ENABLED="true",
        CORE_PEER_LOCALMSPID="Org1MSP", CORE_PEER_ADDRESS="peer0.org1.example.com:17051",
        CORE_PEER_MSPCONFIGPATH=str(org / "users/Admin@org1.example.com/msp"),
        CORE_PEER_TLS_ROOTCERT_FILE=str(org / "peers/peer0.org1.example.com/tls/ca.crt"))
    peer = NETWORK / "scripts/fabric-cli.sh"
    lifecycle = [peer, "peer", "lifecycle", "chaincode"]
    tls = ["--orderer", "127.0.0.1:17050", "--ordererTLSHostnameOverride", "orderer.example.com", "--tls", "--cafile",
           str(NETWORK / "organizations/ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt")]

    run(COMPOSE + ["build", CHAINCODE_SERVICE], env=env)

    package_dir = run_dir / "ccaas-package" / CHAINCODE_VERSION
    package_dir.mkdir(parents=True, exist_ok=True)
    package = package_dir / f"{CHAINCODE_NAME}_{CHAINCODE_VERSION}_ccaas.tar.gz"
    code_package = package_dir / "code.tar.gz"
    if not package.is_file():
        connection_file = package_dir / "connection.json"
        metadata_file = package_dir / "metadata.json"
        connection_file.write_text(json.dumps({
            "address": "data-fence-contract:9999",
            "dial_timeout": "10s",
            "tls_required": False,
        }, separators=(",", ":")))
        metadata_file.write_text(json.dumps({
            "type": "ccaas",
            "label": f"{CHAINCODE_NAME}_{CHAINCODE_VERSION}",
        }, separators=(",", ":")))
        with tarfile.open(code_package, "w:gz") as archive:
            archive.add(connection_file, arcname="connection.json")
        with tarfile.open(package, "w:gz") as archive:
            archive.add(metadata_file, arcname="metadata.json")
            archive.add(code_package, arcname="code.tar.gz")
    package_id = run(
        lifecycle + ["calculatepackageid", package], env=peer_env, capture=True,
    ).strip()
    env["CHAINCODE_ID"] = package_id
    peer_env["CHAINCODE_ID"] = package_id

    installed = json.loads(run(
        lifecycle + ["queryinstalled", "--output", "json"], env=peer_env, capture=True,
    ))
    if not any(item["package_id"] == package_id for item in installed.get("installed_chaincodes", [])):
        run(lifecycle + ["install", package], env=peer_env)

    # Raft election can finish after bootstrap's peer join.
    deadline = time.monotonic() + 45
    while True:
        ready = subprocess.run([str(peer),"peer","channel","fetch","newest",str(run_dir / "latest.block"),
                                "--channelID","mychannel",*tls],env=peer_env,capture_output=True,text=True)
        if ready.returncode == 0:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("Orderer did not become ready: " + ready.stderr[-1000:])
        time.sleep(1)

    previous = subprocess.run(
        lifecycle + ["querycommitted", "--channelID", "mychannel", "--name", CHAINCODE_NAME, "--output", "json"],
        env=peer_env, capture_output=True, text=True,
    )
    if previous.returncode == 0:
        current = json.loads(previous.stdout)
    else:
        current = None
    needs_commit = current is None or current.get("version") != CHAINCODE_VERSION
    sequence = 1 if current is None else int(current["sequence"]) + int(needs_commit)

    run(COMPOSE + ["up", "-d", "--wait", "--wait-timeout", "90", CHAINCODE_SERVICE], env=peer_env)
    definition = ["--channelID", "mychannel", "--name", CHAINCODE_NAME,
                  "--version", CHAINCODE_VERSION, "--sequence", str(sequence),
                  "--channel-config-policy", "/Channel/Application/Endorsement"]
    if needs_commit:
        run(lifecycle + [
            "approveformyorg", *definition, "--package-id", package_id, *tls,
        ], env=peer_env)
        approvals = json.loads(run(
            lifecycle + ["checkcommitreadiness", *definition, "--output", "json"],
            env=peer_env, capture=True,
        ))
        if not approvals.get("approvals", {}).get("Org1MSP"):
            raise RuntimeError("Org1MSP has not approved the CCAAS chaincode definition")
        run(lifecycle + [
            "commit", *definition, *tls, "--peerAddresses", "localhost:17051",
            "--tlsRootCertFiles", peer_env["CORE_PEER_TLS_ROOTCERT_FILE"],
        ], env=peer_env)

    committed = json.loads(run(
        lifecycle + ["querycommitted", "--channelID", "mychannel", "--name", CHAINCODE_NAME, "--output", "json"],
        env=peer_env, capture=True,
    ))
    if committed.get("version") != CHAINCODE_VERSION or int(committed["sequence"]) != sequence:
        raise RuntimeError("Committed chaincode definition does not match the CCAAS package")
    committed.update({
        "package_type": "ccaas",
        "package_id": package_id,
        "image": CHAINCODE_IMAGE,
    })
    temporary_marker = CHAINCODE_MARKER.with_suffix(".tmp")
    temporary_marker.write_text(json.dumps(committed, indent=2))
    temporary_marker.replace(CHAINCODE_MARKER)
    remove_legacy_chaincode_containers()
    print(f"Fabric CCAAS chaincode is ready: {package_id}", flush=True)


def api_python():
    active = os.environ.get("VIRTUAL_ENV")
    prefixes = [Path(active)] if active else [ROOT / ".venv", NETWORK / ".venv", ROOT / "release/.venv"]
    for prefix in prefixes:
        interpreter = prefix / "bin/python"
        if os.access(interpreter, os.X_OK):
            return interpreter
    raise RuntimeError("Activate a Python virtual environment with release/requirements.txt installed.")


def wait_for_local_api(process=None):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            break
        try:
            with urlopen(f"http://{API_HOST}:{API_PORT}/health", timeout=1) as response:
                if response.status == 200:
                    return
        except (URLError, OSError):
            time.sleep(0.25)
    raise RuntimeError(f"Uvicorn did not become ready. Check {LOCAL_API_LOG}.")


def start_local_api(env, interpreter):
    api_env = dict(env, DACF_DATA_DIR=env["DACF_DATA_DIR_HOST"])
    with project_path(LOCAL_API_PID_FILE).open("a+") as pid_file, socket.socket() as listener:
        fcntl.flock(pid_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((API_HOST, API_PORT))
        listener.listen()
        with project_path(LOCAL_API_LOG).open("ab") as log:
            process = subprocess.Popen(
                [str(interpreter), "-m", "uvicorn", "release.management_api:app",
                 "--fd", str(listener.fileno()), "--workers", "1"],
                cwd=ROOT, env=api_env, start_new_session=True, stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT, pass_fds=(listener.fileno(), pid_file.fileno()),
            )
        pid_file.seek(0)
        pid_file.truncate()
        pid_file.write(f"{process.pid}\n")
        pid_file.flush()
    try:
        wait_for_local_api(process)
    except (RuntimeError, KeyboardInterrupt):
        stop_local_api()
        raise


def start(env, hybrid):
    interpreter = api_python() if hybrid else None
    local_running = hybrid and local_api_pid() is not None
    ensure_fabric_images()
    initialized = (NETWORK_STATE / "initialized").is_file() and CHANNEL_BLOCK.is_file()
    if not initialized:
        volumes = run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines()
        if LEDGER_VOLUMES.intersection(volumes):
            raise RuntimeError("Fabric ledger volumes already exist. Check the previous deployment before initializing.")
        if any(path.exists() for path in (NETWORK / "organizations", CHANNEL_BLOCK)):
            raise RuntimeError("Fabric initialization is incomplete. Use reset.sh to clear the partial deployment.")
        if not hybrid:
            run(COMPOSE + ["build", "data_fence_api"], env=env)
        run(["bash", NETWORK / "scripts/bootstrap.sh"], env=env)

    run(COMPOSE + ["up", "-d", "--wait", "--wait-timeout", "120", *FABRIC_SERVICES], env=env)
    deploy_chaincode(NETWORK_STATE, env)

    Path(env["DACF_DATA_DIR_HOST"]).mkdir(parents=True, exist_ok=True, mode=0o700)
    services = DOCKER_FABRIC_SERVICES if hybrid else ()
    run(COMPOSE + ["up", "-d", "--remove-orphans", "--wait", "--wait-timeout", "120", *services], env=env)
    if hybrid:
        if local_running:
            wait_for_local_api()
        else:
            start_local_api(env, interpreter)
    print(
        "Data-Fence is running on port 8000. In WSL, use http://127.0.0.1:18010/docs "
        "from Windows.", flush=True,
    )


def main():
    action, mode = sys.argv[1:]
    hybrid = mode == "--hybrid"
    project_path(STATE)
    project_path(LOCK_FILE)
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with LOCK_FILE.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        verify_project()
        env = deployment_env(action)
        if hybrid:
            if run(COMPOSE + ["ps", "-q", "data_fence_api"], env=env, capture=True).strip():
                raise RuntimeError("The API container is running. Stop it with stop.sh --docker first.")
        elif local_api_pid() is not None:
            raise RuntimeError("WSL Uvicorn is running. Stop it with stop.sh --hybrid first.")
        if action == "chaincode-upgrade":
            ensure_fabric_images()
            run(COMPOSE + ["up", "-d", "--wait", "--wait-timeout", "120", *FABRIC_SERVICES], env=env)
            deploy_chaincode(NETWORK_STATE, env)
        else:
            {"start": start, "stop": stop, "reset": reset}[action](env, hybrid)


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        sys.exit("Another Data-Fence lifecycle command is running.")
    except (RuntimeError, OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Data-Fence: {error}")
