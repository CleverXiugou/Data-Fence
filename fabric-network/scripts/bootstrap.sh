#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CHANNEL_NAME="mychannel"
CA_PORT="17054"
CA_CERT="$ROOT_DIR/organizations/fabric-ca/org1/ca-cert.pem"
ORG1_ROOT="$ROOT_DIR/organizations/peerOrganizations/org1.example.com"
ORDERER_ROOT="$ROOT_DIR/organizations/ordererOrganizations/example.com"
MARKER="$ROOT_DIR/.state/initialized"

fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "缺少命令: $1"
}

require_image() {
  docker image inspect "$1" >/dev/null 2>&1 || fail "本地未找到镜像 $1；按约定不自动下载镜像"
}

wait_tcp() {
  local host="$1"
  local port="$2"
  local label="$3"
  local i
  for i in $(seq 1 60); do
    if timeout 2 bash -c ":</dev/tcp/$host/$port" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker compose --project-name data-fence --file "$ROOT_DIR/docker-compose.yaml" logs --tail=80 "$label" >&2 || true
  fail "等待 $label ($host:$port) 超时"
}

wait_peer() {
  local i
  for i in $(seq 1 60); do
    if "$ROOT_DIR/scripts/fabric-cli.sh" peer channel list >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker compose --project-name data-fence --file "$ROOT_DIR/docker-compose.yaml" logs --tail=80 peer0_org1 >&2 || true
  fail "等待 Peer 的 gRPC/TLS 服务就绪超时"
}

[ -f "$MARKER" ] && { printf 'Fabric MVP 已初始化: %s\n' "$ROOT_DIR"; exit 0; }

require_command docker
require_command curl
require_image data-fence-fabric-tools:2.5.16-amd64
require_image data-fence-fabric-ca:1.5.21-amd64
require_image data-fence-fabric-orderer:2.5.16-amd64
require_image data-fence-fabric-peer:2.5.16-amd64

if [ -e "$ROOT_DIR/organizations/peerOrganizations" ] || [ -e "$ROOT_DIR/organizations/ordererOrganizations" ] || [ -e "$ROOT_DIR/channel-artifacts/$CHANNEL_NAME.block" ]; then
  fail "检测到未完成的生成状态；请先检查目录，不会自动删除或覆盖"
fi

mkdir -p "$ROOT_DIR/organizations/fabric-ca/org1" "$ROOT_DIR/organizations/peerOrganizations" "$ROOT_DIR/organizations/ordererOrganizations" "$ROOT_DIR/channel-artifacts" "$ROOT_DIR/.state"

printf '[1/8] 启动 Org1 Fabric CA\n'
docker compose --project-name data-fence --file "$ROOT_DIR/docker-compose.yaml" up -d ca_org1
for i in $(seq 1 60); do
  if curl -kfsS "https://localhost:$CA_PORT/cainfo" >/dev/null 2>&1 && [ -f "$CA_CERT" ]; then
    break
  fi
  [ "$i" -eq 60 ] && { docker compose --project-name data-fence --file "$ROOT_DIR/docker-compose.yaml" logs --tail=80 ca_org1 >&2 || true; fail "Org1 CA 启动超时"; }
  sleep 1
done

export FABRIC_CA_CLIENT_HOME="$ORG1_ROOT"
mkdir -p "$ORG1_ROOT"
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client enroll -u https://admin:adminpw@localhost:$CA_PORT --caname ca-org1 --tls.certfiles "$CA_CERT"

mkdir -p "$ORG1_ROOT/msp"
printf '%s\n' \
  'NodeOUs:' \
  '  Enable: true' \
  '  ClientOUIdentifier:' \
  "    Certificate: cacerts/localhost-$CA_PORT-ca-org1.pem" \
  '    OrganizationalUnitIdentifier: client' \
  '  PeerOUIdentifier:' \
  "    Certificate: cacerts/localhost-$CA_PORT-ca-org1.pem" \
  '    OrganizationalUnitIdentifier: peer' \
  '  AdminOUIdentifier:' \
  "    Certificate: cacerts/localhost-$CA_PORT-ca-org1.pem" \
  '    OrganizationalUnitIdentifier: admin' \
  '  OrdererOUIdentifier:' \
  "    Certificate: cacerts/localhost-$CA_PORT-ca-org1.pem" \
  '    OrganizationalUnitIdentifier: orderer' > "$ORG1_ROOT/msp/config.yaml"
mkdir -p "$ORG1_ROOT/msp/tlscacerts" "$ORG1_ROOT/tlsca" "$ORG1_ROOT/ca"
cp "$CA_CERT" "$ORG1_ROOT/msp/tlscacerts/ca.crt"
cp "$CA_CERT" "$ORG1_ROOT/tlsca/tlsca.org1.example.com-cert.pem"
cp "$CA_CERT" "$ORG1_ROOT/ca/ca.org1.example.com-cert.pem"

printf '[2/8] 注册并登记 Org1 Peer\n'
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client register --caname ca-org1 --id.name peer0 --id.secret peer0pw --id.type peer --tls.certfiles "$CA_CERT"
PEER_DIR="$ORG1_ROOT/peers/peer0.org1.example.com"
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client enroll -u https://peer0:peer0pw@localhost:$CA_PORT --caname ca-org1 --tls.certfiles "$CA_CERT" -M "$PEER_DIR/msp"
cp "$ORG1_ROOT/msp/config.yaml" "$PEER_DIR/msp/config.yaml"
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client enroll -u https://peer0:peer0pw@localhost:$CA_PORT --caname ca-org1 --enrollment.profile tls --csr.hosts peer0.org1.example.com --csr.hosts localhost --tls.certfiles "$CA_CERT" -M "$PEER_DIR/tls"
cp "$PEER_DIR/tls/tlscacerts/"* "$PEER_DIR/tls/ca.crt"
cp "$PEER_DIR/tls/signcerts/"* "$PEER_DIR/tls/server.crt"
cp "$PEER_DIR/tls/keystore/"* "$PEER_DIR/tls/server.key"

printf '[3/8] 注册并登记 Org1 管理员\n'
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client register --caname ca-org1 --id.name org1admin --id.secret org1adminpw --id.type admin --tls.certfiles "$CA_CERT"
ADMIN_DIR="$ORG1_ROOT/users/Admin@org1.example.com"
"$ROOT_DIR/scripts/fabric-cli.sh" fabric-ca-client enroll -u https://org1admin:org1adminpw@localhost:$CA_PORT --caname ca-org1 --tls.certfiles "$CA_CERT" -M "$ADMIN_DIR/msp"
cp "$ORG1_ROOT/msp/config.yaml" "$ADMIN_DIR/msp/config.yaml"

printf '[4/8] 使用本地 cryptogen 生成 Orderer 本地基础设施证书\n'
"$ROOT_DIR/scripts/fabric-cli.sh" cryptogen generate --config="$ROOT_DIR/configtx/crypto-config-orderer.yaml" --output="$ROOT_DIR/organizations"

printf '[5/8] 启动 Orderer 和 Peer\n'
docker compose --project-name data-fence --file "$ROOT_DIR/docker-compose.yaml" up -d orderer peer0_org1
wait_tcp localhost 17050 orderer
export FABRIC_CFG_PATH=/etc/hyperledger/fabric
export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_LOCALMSPID=Org1MSP
export CORE_PEER_MSPCONFIGPATH="$ORG1_ROOT/users/Admin@org1.example.com/msp"
export CORE_PEER_ADDRESS=peer0.org1.example.com:17051
export CORE_PEER_TLS_ROOTCERT_FILE="$PEER_DIR/tls/ca.crt"
wait_peer

printf '[6/8] 生成应用通道创世区块\n'
export FABRIC_CFG_PATH="$ROOT_DIR/configtx"
"$ROOT_DIR/scripts/fabric-cli.sh" configtxgen -profile OneOrgChannel -outputBlock "$ROOT_DIR/channel-artifacts/$CHANNEL_NAME.block" -channelID "$CHANNEL_NAME"

printf '[7/8] 让 Orderer 加入应用通道\n'
ORDERER_TLS="$ORDERER_ROOT/orderers/orderer.example.com/tls"
"$ROOT_DIR/scripts/fabric-cli.sh" osnadmin channel join --channelID "$CHANNEL_NAME" --config-block "$ROOT_DIR/channel-artifacts/$CHANNEL_NAME.block" -o localhost:17053 --ca-file "$ORDERER_TLS/ca.crt" --client-cert "$ORDERER_TLS/server.crt" --client-key "$ORDERER_TLS/server.key"

printf '[8/8] 让 Org1 Peer 加入应用通道\n'
export FABRIC_CFG_PATH=/etc/hyperledger/fabric
"$ROOT_DIR/scripts/fabric-cli.sh" peer channel join -b "$ROOT_DIR/channel-artifacts/$CHANNEL_NAME.block"
"$ROOT_DIR/scripts/fabric-cli.sh" peer channel list

touch "$MARKER"
printf 'Fabric MVP 网络初始化完成: %s\n' "$ROOT_DIR"
