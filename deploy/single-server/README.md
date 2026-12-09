# Data-Fence single-server Docker deployment

The existing Fabric CA, Orderer and Peer stay in the `fabric-mvp` Compose project. `docker-compose.api.yaml` adds the unified FastAPI container to that stack. The API container uses host networking so its existing Fabric SDK settings continue to reach `localhost:17050`, `localhost:17051` and `localhost:17054`. Fabric chaincode continues to run in Docker containers launched by the Peer. Initialization and chaincode administration use one-shot containers from Fabric Tools and Fabric CA images.

The API container mounts the current Fabric certificates, wallet and DACF state from the project directories. The migration does not reset the Fabric channel, ledger, identities, ciphertext database or DACF setup.

## One-command migration of the existing amd64 server

From the project root in WSL, run:

```bash
bash deploy/single-server/deploy-docker.sh
```

The script defaults to SSH user `eric`, server `219.228.135.118` and project path `/home/eric/Data-Fence`. Override these with `DEPLOY_USER`, `DATA_FENCE_SERVER_IP` or `REMOTE_PROJECT_ROOT` if needed. SSH and sudo may prompt for passwords.

The script transfers the current source while preserving server-generated credentials, ledgers and application state. It imports the prebuilt API, administration and Fabric Tools images before stopping the existing `dacf-api.service` and `dacf-fabric.service`, then starts Fabric and FastAPI with the existing Compose project name. It does not run `setup_fresh_dev.py --reset` or remove Docker volumes.

The local Docker image must be built for `linux/amd64` and tagged `data-fence-api:local`. Build it before deployment with:

```bash
docker build --file deploy/single-server/api.Dockerfile --tag data-fence-api:local .
```

The one-command script builds the administration image, pulls and includes the Fabric Tools image if needed, then uploads all images with the source archive. The server does not need internet access for these images or Python/Charm dependencies. It must already have the Fabric network images required by the existing deployment.

For a fresh deployment, initialize the Fabric network and API through the administration container:

```bash
bash deploy/single-server/admin.sh setup
```

The host needs Docker access and Compose. Python and Go are not required for running the API or managing Fabric through the provided administration commands.

After migration, use the project helper to manage the whole stack. It loads `fresh-dev.env` and sets the persistent DACF state mount automatically:

```bash
bash deploy/single-server/compose.sh ps
bash deploy/single-server/compose.sh stop
bash deploy/single-server/compose.sh start
```

## Rename the server project directory

For an existing Docker deployment at `/home/eric/DACF`, stop the project without deleting named ledger volumes, rename the directory, update the saved absolute DACF data path, then start from the new location:

```bash
sudo systemctl disable --now dacf-api.service dacf-fabric.service 2>/dev/null || true
sudo docker compose \
  --project-name fabric-mvp \
  --file /home/eric/DACF/fabric-network/docker-compose.yaml \
  --file /home/eric/DACF/deploy/single-server/docker-compose.api.yaml \
  down
sudo mv /home/eric/DACF /home/eric/Data-Fence
sudo sed -i 's|/home/eric/DACF|/home/eric/Data-Fence|g' \
  /home/eric/Data-Fence/release/.state/fresh-dev.env
cd /home/eric/Data-Fence
bash deploy/single-server/compose.sh up -d
curl --fail --retry 30 --retry-delay 2 --retry-connrefused \
  http://127.0.0.1:8000/health
```

The Compose project name remains `fabric-mvp`, so the existing named Fabric ledger volumes remain associated with the stack. The rename does not run the network reset command.

## Move an existing deployment from `/opt/fabric-system/DACF`

Stop the API and the Fabric Compose stack before moving the project. Use the old path for the shutdown command and do not add `--volumes`:

```bash
sudo systemctl disable --now dacf-api.service dacf-fabric.service 2>/dev/null || true
sudo docker stop data-fence-api 2>/dev/null || true
sudo docker compose \
  --project-name fabric-mvp \
  --file /opt/fabric-system/DACF/fabric-network/docker-compose.yaml \
  --file /opt/fabric-system/DACF/deploy/single-server/docker-compose.api.yaml \
  down
```

Copy the complete project, including hidden state directories, to the new location:

```bash
sudo mkdir -p /home/eric/DACF
sudo rsync -aHAX --numeric-ids /opt/fabric-system/DACF/ /home/eric/DACF/
sudo sed -i 's|/opt/fabric-system/DACF|/home/eric/DACF|g' \
  /home/eric/DACF/release/.state/fresh-dev.env
```

Verify that the initialized state and Docker ledger volumes remain present:

```bash
test -f /home/eric/DACF/release/.state/fresh-dev.env
test -f /home/eric/DACF/fabric-network/channel-artifacts/mychannel.block
sudo docker volume ls --filter name=fabric-mvp
```

Start the project from the new path using the existing API image:

```bash
cd /home/eric/DACF
source release/.state/fresh-dev.env
export DATA_FENCE_UID="$(id -u)" DATA_FENCE_GID="$(id -g)"
export DACF_DATA_DIR_HOST="$DACF_DATA_DIR"
sudo --preserve-env=DATA_FENCE_UID,DATA_FENCE_GID,DACF_DATA_DIR_HOST \
  docker compose --project-name fabric-mvp \
  --file fabric-network/docker-compose.yaml \
  --file deploy/single-server/docker-compose.api.yaml up -d
curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8000/health
```

After verifying the API, the old project directory can be removed separately. Keep it until the moved service has passed API and Fabric checks.

To rebuild the local image after changing the API or its dependencies, run this from the project root on the amd64 workstation:

```bash
docker build --file deploy/single-server/api.Dockerfile --tag data-fence-api:local .
```

## Check and manage the Docker deployment

Run these commands on the server from the repository root:

```bash
docker compose \
  --project-name fabric-mvp \
  --file fabric-network/docker-compose.yaml \
  --file deploy/single-server/docker-compose.api.yaml \
  ps

curl -fsS http://127.0.0.1:8000/health
docker logs --tail 100 data-fence-api
```

The API container is named `data-fence-api` and listens on port 8000. To restart it:

```bash
docker restart data-fence-api
```

To stop only FastAPI:

```bash
docker stop data-fence-api
```

To stop the whole stack without removing its data, use both Compose files and omit `--volumes`:

```bash
docker compose \
  --project-name fabric-mvp \
  --file fabric-network/docker-compose.yaml \
  --file deploy/single-server/docker-compose.api.yaml \
  down
```

Limit inbound TCP port 8000 to trusted lab clients with the server firewall. Fabric CA, Peer and Orderer ports remain bound according to `fabric-network/docker-compose.yaml`.
