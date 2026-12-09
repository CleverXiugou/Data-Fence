"""Create a fresh local development network and prepare the unified API.

Use --reset to replace the local ledger and certificates, or --clean-fabric to clear the ledger and stop.
Generated filesystem state is archived; Docker ledger volumes are removed. By default,
the algorithm API is initialized; use --manual-init to leave it ready for manual calls.
"""
from __future__ import annotations
import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import secrets
import shlex
import signal
import shutil
import socket
import subprocess
import sys
import time

if __package__:
    from .restart_service import ENV_FILE, ROOT
else:
    from restart_service import ENV_FILE, ROOT
NETWORK = ROOT / "fabric-network"
COMPOSE = ["docker", "compose", "--project-name", "fabric-mvp", "--file", str(NETWORK / "docker-compose.yaml")]
COMPOSE_API = COMPOSE + ["--file", str(ROOT / "deploy/single-server/docker-compose.api.yaml")]
LEDGER_VOLUMES = ("fabric-mvp_orderer_data", "fabric-mvp_peer0_org1_data")
ADMIN_IMAGE = "data-fence-admin:local"


def run(command, *, env=None, capture=False):
    return subprocess.run([str(x) for x in command], cwd=ROOT, env=env, check=True,
                          text=True, stdout=subprocess.PIPE if capture else None).stdout


def checked_path(path):
    if path.is_symlink() or not path.resolve().is_relative_to(ROOT):
        raise RuntimeError("Refusing to move a path outside the project: " + str(path))
    return path


def archive(path, destination):
    checked_path(path); checked_path(destination)
    if path.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        path.rename(destination)


def purge_previous_state(current_run):
    state_root = ROOT / "release/.state"
    setup_root = state_root / "dev-setups"
    if state_root.is_symlink() or setup_root.is_symlink():
        raise RuntimeError("Refusing to purge state through a symlink")
    setup_root_resolved = setup_root.resolve()
    current_resolved = current_run.resolve()
    if current_resolved.parent != setup_root_resolved:
        raise RuntimeError("Current development setup is outside the expected state directory")

    def remove(path, boundary):
        if path.is_symlink() or not path.resolve().is_relative_to(boundary):
            raise RuntimeError("Refusing to purge an unexpected path: " + str(path))
        try:
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()
        except PermissionError:
            relative_path = path.relative_to(ROOT).as_posix()
            subprocess.run(
                [
                    "docker", "run", "--rm", "--user", "0:0",
                    "--volume", f"{ROOT}:/workspace",
                    "--entrypoint", "/bin/sh", ADMIN_IMAGE,
                    "-c", 'rm -rf -- "$1"', "sh", f"/workspace/{relative_path}",
                ],
                check=True,
            )

    for path in setup_root.iterdir():
        if path == current_run:
            continue
        remove(path, setup_root_resolved)
    for name in ("previous-network", "previous-service.env"):
        path = current_run / name
        if path.exists() or path.is_symlink():
            remove(path, current_resolved)
    old_service_state = state_root / "service"
    if old_service_state.is_symlink():
        raise RuntimeError("Refusing to purge service state through a symlink")
    if old_service_state.exists():
        remove(old_service_state, state_root.resolve())


def stop_local_api(*, wait_for_port=True):
    # Match the API entry point and this checkout before sending a signal.
    stopped_pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = (entry / "cmdline").read_bytes().split(b"\0")
            cwd = (entry / "cwd").resolve()
            project_service = b"uvicorn" in args and b"release.management_api:app" in args and cwd == ROOT
            if not project_service:
                continue
            if not wait_for_port or (b"--port" in args and args[args.index(b"--port") + 1] == b"8000"):
                pid = int(entry.name)
                os.kill(pid, signal.SIGTERM)
                stopped_pids.append(pid)
                deadline = time.monotonic() + 60
                while entry.exists() and time.monotonic() < deadline:
                    if (entry / "stat").read_text().split()[2] == "Z":
                        break
                    time.sleep(.2)
                if entry.exists():
                    try:
                        if (entry / "stat").read_text().split()[2] != "Z":
                            raise RuntimeError("Previous project API did not stop within 60 seconds (pid " + str(pid) + ")")
                    except FileNotFoundError:
                        pass
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass

    if not wait_for_port:
        return

    deadline = time.monotonic() + 60
    while True:
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", 8000))
                break
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
        if time.monotonic() >= deadline:
            owner = ", ".join(map(str, stopped_pids)) or "unknown process"
            raise RuntimeError("Port 8000 is still occupied after waiting 60 seconds; stopped API pid(s): " + owner + ". Check the process that owns the port before retrying.")
        time.sleep(.5)
    if stopped_pids:
        print("Stopped the previous project API and released port 8000", flush=True)


def stop_api_container():
    subprocess.run(
        ["docker", "stop", "data-fence-api"],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def api_compose_env(env):
    compose_env = dict(env)
    compose_env.update(
        DATA_FENCE_UID=os.environ.get("DATA_FENCE_UID", str(os.getuid())),
        DATA_FENCE_GID=os.environ.get("DATA_FENCE_GID", str(os.getgid())),
        DACF_DATA_DIR_HOST=env["DACF_DATA_DIR"],
    )
    return compose_env


def verify_local_fabric_project():
    context = run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture=True).strip()
    endpoint = context if os.environ.get("DOCKER_CONTEXT") else os.environ.get("DOCKER_HOST") or context
    if not endpoint.startswith("unix://"):
        raise RuntimeError("Fabric cleanup requires a local Docker Unix socket")

    containers = run(["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=fabric-mvp"], capture=True)
    for container in containers.split():
        item = json.loads(run(["docker", "inspect", container], capture=True))[0]
        labels = item["Config"]["Labels"] or {}
        config_files = labels.get("com.docker.compose.project.config_files", "")
        if str(NETWORK / "docker-compose.yaml") not in config_files:
            raise RuntimeError("Docker project fabric-mvp belongs to another Compose file")

    project_resources = [("volume", name) for name in LEDGER_VOLUMES]
    project_resources.append(("network", "fabric_mvp"))
    for kind, name in project_resources:
        existing = run(["docker", kind, "ls", "--format", "{{.Name}}"], capture=True).splitlines()
        if name in existing:
            item = json.loads(run(["docker", kind, "inspect", name], capture=True))[0]
            if (item.get("Labels") or {}).get("com.docker.compose.project") != "fabric-mvp":
                raise RuntimeError("Unexpected owner for Docker resource " + name)


def reset_network(run_dir, *, cleanup_only=False):
    for name in ("organizations", "channel-artifacts", ".state"):
        checked_path(NETWORK / name)
    checked_path(ENV_FILE)
    checked_path(run_dir / "previous-network")
    verify_local_fabric_project()
    stop_api_container()
    stop_local_api(wait_for_port=not cleanup_only)

    names = run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture=True).splitlines()
    for name in names:
        if not name.startswith("dev-peer0.org1.example.com-identity-binding_"):
            continue
        container = json.loads(run(["docker", "inspect", name], capture=True))[0]
        networks = container["NetworkSettings"]["Networks"]
        # Docker Desktop also runs this project's chaincode in host mode.
        host_runtime = (
            container["HostConfig"]["NetworkMode"] == "host"
            and "-peer.address=127.0.0.1:17052" in (container["Config"]["Cmd"] or [])
            and (container["Config"]["Labels"] or {}).get("org.hyperledger.fabric.chaincode.type") == "GOLANG"
        )
        if "fabric_mvp" in networks or host_runtime:
            run(["docker", "rm", "-f", container["Id"]])

    run(COMPOSE_API + ["down", "--volumes"])
    remaining = set(run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines())
    if remaining.intersection(LEDGER_VOLUMES):
        raise RuntimeError("Fabric ledger volumes remain attached or could not be removed")

    for name in ("organizations", "channel-artifacts", ".state"):
        archive(NETWORK / name, run_dir / "previous-network" / name)
    archive(ENV_FILE, run_dir / "previous-service.env")


def deploy_chaincode(run_dir, env):
    org = NETWORK / "organizations/peerOrganizations/org1.example.com"
    peer_env = dict(env, FABRIC_CFG_PATH="/etc/hyperledger/fabric", CORE_PEER_TLS_ENABLED="true",
        CORE_PEER_LOCALMSPID="Org1MSP", CORE_PEER_ADDRESS="localhost:17051",
        CORE_PEER_MSPCONFIGPATH=str(org / "users/Admin@org1.example.com/msp"),
        CORE_PEER_TLS_ROOTCERT_FILE=str(org / "peers/peer0.org1.example.com/tls/ca.crt"))
    peer = NETWORK / "scripts/fabric-cli.sh"
    package = run_dir / "identity-binding_1.5.tar.gz"
    run([peer,"peer","lifecycle","chaincode","package",package,"--path",NETWORK / "chaincode",
         "--lang","golang","--label","identity-binding_1.5"], env=peer_env)
    run([peer,"peer","lifecycle","chaincode","install",package], env=peer_env)
    package_id = run([peer,"peer","lifecycle","chaincode","calculatepackageid",package], env=peer_env, capture=True).strip()
    definition = ["--channelID","mychannel","--name","identity-binding","--version","1.5","--sequence","1",
                  "--channel-config-policy","/Channel/Application/Endorsement"]
    tls = ["--orderer","localhost:17050","--ordererTLSHostnameOverride","orderer.example.com","--tls","--cafile",
           str(NETWORK / "organizations/ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt")]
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
    run([peer,"peer","lifecycle","chaincode","approveformyorg",*definition,"--package-id",package_id,*tls],env=peer_env)
    approvals = json.loads(run([peer,"peer","lifecycle","chaincode","checkcommitreadiness",*definition,"--output","json"],
                              env=peer_env,capture=True))
    if not approvals.get("approvals",{}).get("Org1MSP"):
        raise RuntimeError("Org1MSP has not approved the new definition")
    run([peer,"peer","lifecycle","chaincode","commit",*definition,*tls,"--peerAddresses","localhost:17051",
         "--tlsRootCertFiles",peer_env["CORE_PEER_TLS_ROOTCERT_FILE"]],env=peer_env)
    committed = json.loads(run([peer,"peer","lifecycle","chaincode","querycommitted","--channelID","mychannel",
                               "--name","identity-binding","--output","json"],env=peer_env,capture=True))
    if committed.get("version") != "1.5" or int(committed.get("sequence",0)) != 1:
        raise RuntimeError("Unexpected committed chaincode definition")
    (run_dir / "chaincode.json").write_text(json.dumps(committed,indent=2))
    print("Current chaincode deployed: version 1.5, sequence 1",flush=True)


def initialize_service(run_dir, env, *, manual_init=False):
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen

    base_url = "http://127.0.0.1:" + env["PORT"]

    def api_request(method, path, payload=None):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request = Request(base_url + path, data=body, method=method,
                          headers={"Content-Type": "application/json"} if body is not None else {})
        try:
            response = urlopen(request, timeout=60)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None

    compose_env = api_compose_env(env)
    run(COMPOSE_API + ["up", "-d", "data_fence_api"], env=compose_env)
    try:
        ready_deadline = time.monotonic() + 120
        while time.monotonic() < ready_deadline:
            try:
                status, schema = api_request("GET", "/openapi.json")
                if status == 200 and isinstance(schema, dict) and "/v1/algorithm/genca" in schema.get("paths", {}):
                    break
            except (OSError, URLError, ValueError):
                pass
            time.sleep(0.5)
        else:
            logs = run(COMPOSE_API + ["logs", "--tail=80", "data_fence_api"],
                       env=compose_env, capture=True)
            raise RuntimeError("Docker API did not become ready:\n" + logs)

        if not manual_init:
            roster=["UT","UT_BACKUP"]
            for name,body,expected in (("genca",{"action":"init","authorities":roster},200),
                                       ("genca",{"action":"advance","time":60000},200),
                                       ("instance",None,200),("global-setup",None,200)):
                status, _ = api_request("POST", "/v1/algorithm/"+name, body)
                if status != expected:
                    raise RuntimeError("Algorithm initialization failed: " + name + " HTTP " + str(status))
                print("Initialized " + name,flush=True)
            status, election = api_request("POST", "/v1/algorithm/genca", {"action":"status"})
            if status != 200 or election.get("CA") not in roster:
                raise RuntimeError("Algorithm initialization failed: no elected CA")
            for authority in roster:
                status, _ = api_request("POST", "/v1/algorithm/auth-setup", {"name":authority})
                if status != 201:
                    raise RuntimeError("Authority initialization failed: " + authority + " HTTP " + str(status))
                print("Initialized authority " + authority,flush=True)
        else:
            print("Algorithm API is ready; no algorithm endpoints were initialized",flush=True)
    except BaseException:
        subprocess.run(
            COMPOSE_API + ["stop", "data_fence_api"],
            cwd=ROOT,
            env=compose_env,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        raise


def create_run_dir():
    os.umask(0o077)
    setup_root = checked_path(ROOT / "release/.state/dev-setups")
    run_dir = setup_root / (time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    run_dir.mkdir(parents=True, mode=0o700)
    (run_dir / "service").mkdir(mode=0o700)
    return run_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--reset", action="store_true", help="replace this project's local Fabric development environment")
    mode.add_argument("--clean-fabric", action="store_true", help="delete local Fabric ledgers and stop before setup")
    parser.add_argument("--manual-init",action="store_true",help="skip algorithm API initialization so it can be performed manually")
    parser.add_argument("--purge-previous-state",action="store_true",help="delete this project's archived development state after a successful setup")
    args = parser.parse_args()
    if args.clean_fabric and (args.manual_init or args.purge_previous_state):
        parser.error("--clean-fabric only cleans Fabric and takes no setup options")

    lock_path = checked_path(ROOT / "release/.state/fabric-operation.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("Fabric setup or cleanup is already running in this checkout")
        execute(args, parser)


def execute(args, parser):
    if args.clean_fabric:
        run_dir = create_run_dir()
        reset_network(run_dir, cleanup_only=True)
        print("Local Fabric ledgers deleted. Archived setup files: " + str(run_dir), flush=True)
        print("Redeploy: bash deploy/single-server/admin.sh setup --manual-init", flush=True)
        return

    run(["docker","info"],capture=True)
    for image in ("hyperledger/fabric-ca:1.5.21","hyperledger/fabric-tools:2.5.16","hyperledger/fabric-orderer:2.5.16","hyperledger/fabric-peer:2.5.16","hyperledger/fabric-ccenv:2.5","hyperledger/fabric-baseos:2.5"):
        run(["docker","image","inspect",image],capture=True)
    occupied = any((NETWORK / name).exists() for name in ("organizations","channel-artifacts",".state")) or ENV_FILE.exists()
    if occupied and not args.reset:
        parser.error("Existing development state detected; use --reset to replace it")
    run_dir = create_run_dir()
    if args.reset:
        reset_network(run_dir)
    else:
        stop_api_container()
        stop_local_api()
    env = {k:v for k,v in os.environ.items() if not k.startswith(("FABRIC_","CORE_PEER_","DACF_","MANAGEMENT_API_"))}
    settings = {"DACF_DATA_DIR":str(run_dir / "service"),"FABRIC_WALLET_DIR":str(NETWORK / ".state/wallet"),
        "FABRIC_SDK_PROFILE":str(NETWORK / ".state/fabric-sdk-network.json"),
        "HOST":"127.0.0.1","PORT":"8000",
        "PYTHONDONTWRITEBYTECODE":"1"}
    env.update(settings)
    with os.fdopen(os.open(ENV_FILE,os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600),"w") as output:
        output.write("# Local development secrets. Do not commit or send to browsers.\n")
        output.writelines("export "+name+"="+shlex.quote(value)+"\n" for name,value in settings.items())
    compose_env = api_compose_env(env)
    run(COMPOSE_API + ["build", "data_fence_api"], env=compose_env)
    run(["bash",NETWORK / "scripts/bootstrap.sh"],env=env)
    deploy_chaincode(run_dir,env)
    initialize_service(run_dir,env,manual_init=args.manual_init)
    if args.purge_previous_state:
        purge_previous_state(run_dir)
    print("FRESH_DEVELOPMENT_ENVIRONMENT_READY",flush=True)
    if args.manual_init:
        print("Algorithm state is uninitialized; initialize it through the API manually.",flush=True)
    print("Environment file: " + str(ENV_FILE))
    print("Docker Compose starts the Fabric network and unified API.")


if __name__ == "__main__":
    main()
