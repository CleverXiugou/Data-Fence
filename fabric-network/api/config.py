import os
from dataclasses import dataclass
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    root_dir: Path = ROOT_DIR
    channel_name: str = "mychannel"
    chaincode_name: str = "data-fence-contract"
    ca_url: str = "https://localhost:17054"
    ca_name: str = "ca-org1"
    ca_cert: Path = ROOT_DIR / "organizations/fabric-ca/org1/ca-cert.pem"
    ca_registrar_id: str = "admin"
    ca_registrar_secret: str = "adminpw"
    admin_identity_name: str = "Admin@org1.example.com"
    admin_msp_id: str = "Org1MSP"
    admin_msp_dir: Path = ROOT_DIR / "organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
    peer_name: str = "peer0.org1.example.com"
    peer_url: str = "localhost:17051"
    peer_tls_ca: Path = ROOT_DIR / "organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
    orderer_name: str = "orderer.example.com"
    orderer_url: str = "localhost:17050"
    orderer_tls_ca: Path = ROOT_DIR / "organizations/ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt"
    wallet_dir: Path = ROOT_DIR / ".state/wallet"
    sdk_profile_path: Path = ROOT_DIR / ".state/fabric-sdk-network.json"

    @classmethod
    def from_env(cls) -> "Settings":
        defaults = cls()
        return cls(
            channel_name=os.getenv("FABRIC_CHANNEL_NAME", defaults.channel_name),
            chaincode_name=os.getenv("FABRIC_CHAINCODE_NAME", defaults.chaincode_name),
            ca_url=os.getenv("FABRIC_CA_URL", defaults.ca_url),
            ca_name=os.getenv("FABRIC_CA_NAME", defaults.ca_name),
            ca_cert=Path(os.getenv("FABRIC_CA_CERT", str(defaults.ca_cert))),
            ca_registrar_id=os.getenv("FABRIC_CA_REGISTRAR_ID", defaults.ca_registrar_id),
            ca_registrar_secret=os.getenv("FABRIC_CA_REGISTRAR_SECRET", defaults.ca_registrar_secret),
            admin_identity_name=os.getenv("FABRIC_ADMIN_IDENTITY", defaults.admin_identity_name),
            admin_msp_id=os.getenv("FABRIC_ADMIN_MSP_ID", defaults.admin_msp_id),
            admin_msp_dir=Path(os.getenv("FABRIC_ADMIN_MSP_DIR", str(defaults.admin_msp_dir))),
            peer_name=os.getenv("FABRIC_PEER_NAME", defaults.peer_name),
            peer_url=os.getenv("FABRIC_PEER_URL", defaults.peer_url),
            peer_tls_ca=Path(os.getenv("FABRIC_PEER_TLS_CA", str(defaults.peer_tls_ca))),
            orderer_name=os.getenv("FABRIC_ORDERER_NAME", defaults.orderer_name),
            orderer_url=os.getenv("FABRIC_ORDERER_URL", defaults.orderer_url),
            orderer_tls_ca=Path(os.getenv("FABRIC_ORDERER_TLS_CA", str(defaults.orderer_tls_ca))),
            wallet_dir=Path(os.getenv("FABRIC_WALLET_DIR", str(defaults.wallet_dir))),
            sdk_profile_path=Path(os.getenv("FABRIC_SDK_PROFILE", str(defaults.sdk_profile_path))),
        )
