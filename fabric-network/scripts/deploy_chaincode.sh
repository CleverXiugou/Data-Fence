#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SAMPLES_DIR="${FABRIC_SAMPLES_DIR:-/home/eric/projects/fabric-samples}"
CC_VERSION="${CC_VERSION:-1.8}"
CHANNEL_NAME="${FABRIC_CHANNEL_NAME:-mychannel}"
export FABRIC_CFG_PATH="$SAMPLES_DIR/config"
export CORE_PEER_TLS_ENABLED=true CORE_PEER_LOCALMSPID=Org1MSP CORE_PEER_ADDRESS=localhost:17051
export CORE_PEER_MSPCONFIGPATH="$ROOT_DIR/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
export CORE_PEER_TLS_ROOTCERT_FILE="$ROOT_DIR/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
PEER="$SAMPLES_DIR/bin/peer"
PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python3}"
ORDERER_CA="$ROOT_DIR/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt"
DEPLOY_DIR="$ROOT_DIR/.state/chaincode-deployments/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$DEPLOY_DIR"
if "$PEER" lifecycle chaincode querycommitted -C "$CHANNEL_NAME" -n identity-binding --output json > "$DEPLOY_DIR/previous.json" 2> "$DEPLOY_DIR/query.log"; then
  SEQUENCE="$($PYTHON_BIN -c 'import json,sys; print(int(json.load(open(sys.argv[1]))["sequence"])+1)' "$DEPLOY_DIR/previous.json")"
else
  echo "无法读取现有链码定义，请先检查网络；此升级脚本不重建网络。" >&2
  exit 1
fi
PACKAGE="$DEPLOY_DIR/identity-binding.tar.gz"
"$PEER" lifecycle chaincode package "$PACKAGE" --path "$ROOT_DIR/chaincode" --lang golang --label "identity-binding_${CC_VERSION}"
"$PEER" lifecycle chaincode install "$PACKAGE"
PACKAGE_ID="$("$PEER" lifecycle chaincode calculatepackageid "$PACKAGE")"
DEFINITION=(--channelID "$CHANNEL_NAME" --name identity-binding --version "$CC_VERSION" --sequence "$SEQUENCE" --channel-config-policy /Channel/Application/Endorsement)
ORDERER=(--orderer localhost:17050 --ordererTLSHostnameOverride orderer.example.com --tls --cafile "$ORDERER_CA")
"$PEER" lifecycle chaincode approveformyorg "${DEFINITION[@]}" --package-id "$PACKAGE_ID" "${ORDERER[@]}"
"$PEER" lifecycle chaincode checkcommitreadiness "${DEFINITION[@]}" --output json > "$DEPLOY_DIR/approvals.json"
"$PYTHON_BIN" -c 'import json,sys; assert json.load(open(sys.argv[1]))["approvals"]["Org1MSP"]' "$DEPLOY_DIR/approvals.json"
"$PEER" lifecycle chaincode commit "${DEFINITION[@]}" "${ORDERER[@]}" --peerAddresses localhost:17051 --tlsRootCertFiles "$CORE_PEER_TLS_ROOTCERT_FILE"
"$PEER" lifecycle chaincode querycommitted -C "$CHANNEL_NAME" -n identity-binding --output json > "$DEPLOY_DIR/committed.json"
"$PYTHON_BIN" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["version"]==sys.argv[2] and int(d["sequence"])==int(sys.argv[3]); print("CHAINCODE_UPGRADE_OK version="+d["version"]+" sequence="+str(d["sequence"]))' "$DEPLOY_DIR/committed.json" "$CC_VERSION" "$SEQUENCE"
