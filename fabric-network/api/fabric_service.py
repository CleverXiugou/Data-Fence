import asyncio
import json
import shutil
import hashlib
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any

from .config import Settings
from .errors import (
    FabricOperationError,
    FabricDataUploadError,
    FabricBindError,
    FabricIdentityStatusError,
    FabricIdentityAttributeError,
    FabricPassportError,
    FabricDataAccessError,
    FabricDataQueryError,
    FabricCAEnrollError,
    FabricCARegisterError,
    WalletSaveError,
)


QUERY_TIMEOUT_SECONDS = 15
INVOKE_TIMEOUT_SECONDS = 60


class FabricService:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.from_env()
        self._load_lock = threading.RLock()
        self._sdk: Any = None
        self._wallet: Any = None
        self._ca: Any = None
        self._ca_registrar: Any = None
        self._wallet_module: Any = None

    def _profile(self) -> dict[str, Any]:
        return {
            "name": "fabric-mvp",
            "version": "1.0.0",
            "client": {"organization": "Org1"},
            "organizations": {
                "Org1": {
                    "mspid": self.settings.admin_msp_id,
                    "peers": [self.settings.peer_name],
                    "certificateAuthorities": [self.settings.ca_name],
                }
            },
            "peers": {
                self.settings.peer_name: {
                    "url": self.settings.peer_url,
                    "tlsCACerts": {"path": str(self.settings.peer_tls_ca)},
                    "grpcOptions": {"grpc.ssl_target_name_override": self.settings.peer_name},
                }
            },
            "orderers": {
                self.settings.orderer_name: {
                    "url": self.settings.orderer_url,
                    "tlsCACerts": {"path": str(self.settings.orderer_tls_ca)},
                    "grpcOptions": {"grpc.ssl_target_name_override": self.settings.orderer_name},
                }
            },
            "certificateAuthorities": {
                self.settings.ca_name: {
                    "url": self.settings.ca_url,
                    "caName": self.settings.ca_name,
                    "tlsCACerts": {"path": str(self.settings.ca_cert)},
                }
            },
        }

    def _load_sdk(self) -> None:
        with self._load_lock:
            self._initialize_sdk()

    def _set_ca_timeouts(self):
        for name in ("_send_ca_post","_send_ca_get","_send_ca_delete","_send_ca_update"):
            original = getattr(self._ca._ca_client,name)
            def bounded(*args,_original=original,**kwargs):
                kwargs.setdefault("timeout",(5,20))
                return _original(*args,**kwargs)
            setattr(self._ca._ca_client,name,bounded)

    def _initialize_sdk(self) -> None:
        if self._sdk is not None:
            return
        try:
            from hfc.fabric import Client
            from hfc.fabric_ca.caservice import Enrollment, ca_service
            from hfc.fabric_network import wallet
        except ImportError as exc:
            raise FabricBindError(
                "Python Fabric SDK is not installed; install fabric-sdk-py before starting the API"
            ) from exc

        required_paths = (
            self.settings.ca_cert,
            self.settings.peer_tls_ca,
            self.settings.orderer_tls_ca,
            self.settings.admin_msp_dir,
        )
        missing = [str(path) for path in required_paths if not path.exists()]
        if missing:
            raise FabricBindError("Fabric credential path does not exist: " + ", ".join(missing))

        self.settings.sdk_profile_path.parent.mkdir(parents=True, exist_ok=True)
        self.settings.sdk_profile_path.write_text(
            json.dumps(self._profile(), indent=2),
            encoding="utf-8",
        )
        self.settings.wallet_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.settings.wallet_dir.chmod(0o700)
        wallet_class = getattr(wallet, "FileSystenWallet", None) or getattr(wallet, "FileSystemWallet")
        self._wallet_module = wallet
        self._wallet = wallet_class(str(self.settings.wallet_dir))
        self._ensure_admin_wallet()
        self._sdk = Client(net_profile=str(self.settings.sdk_profile_path))
        self._sdk.new_channel(self.settings.channel_name)
        self._ca = ca_service(
            target=self.settings.ca_url,
            ca_certs_path=str(self.settings.ca_cert),
            ca_name=self.settings.ca_name,
        )
        self._set_ca_timeouts()

    def _ensure_ca_registrar(self):
        # Existing identities can query/upload/access while the CA is down.
        # Enrollment is only required for a new certificate, in the caller's
        # worker thread; aiogrpc construction stays on the HTTP event loop.
        with self._load_lock:
            if self._ca_registrar is not None:
                return
            try:
                self._ca_registrar = self._ca.enroll(self.settings.ca_registrar_id,self.settings.ca_registrar_secret)
            except Exception as exc:
                raise FabricCARegisterError("failed to enroll Fabric CA registrar; retry after CA recovery") from exc

    def _ensure_admin_wallet(self) -> None:
        admin_name = self.settings.admin_identity_name
        if self._wallet.exists(admin_name):
            return
        keystore_files = list((self.settings.admin_msp_dir / "keystore").glob("*"))
        cert_path = self.settings.admin_msp_dir / "signcerts" / "cert.pem"
        if not keystore_files or not cert_path.exists():
            raise WalletSaveError("Admin@org1.example.com credential files are incomplete")
        admin_dir = self.settings.wallet_dir / admin_name
        admin_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(keystore_files[0], admin_dir / "private_sk")
        shutil.copyfile(cert_path, admin_dir / "enrollmentCert.pem")
        admin_dir.chmod(0o700)
        (admin_dir / "private_sk").chmod(0o600)
        (admin_dir / "enrollmentCert.pem").chmod(0o600)

    def _user(self, user_id: str) -> Any:
        # fabric-sdk-py 0.9.0 passes wallet paths as strings to
        # cryptography; construct the User with PEM bytes for Python 3.
        from hfc.fabric.user import create_user
        from hfc.util.keyvaluestore import FileKeyValueStore

        identity_dir = self.settings.wallet_dir / user_id
        key_path = identity_dir / "private_sk"
        cert_path = identity_dir / "enrollmentCert.pem"
        if not key_path.exists() or not cert_path.exists():
            raise FabricBindError("wallet identity does not exist: " + user_id)
        return create_user(
            user_id,
            "Org1",
            FileKeyValueStore(str(self.settings.wallet_dir)),
            self.settings.admin_msp_id,
            key_path.read_bytes(),
            cert_path.read_bytes(),
        )

    def _provisioning_secret(self, user_id):
        directory = self.settings.wallet_dir.parent / "identity-provisioning"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        path = directory / (hashlib.sha256(user_id.encode()).hexdigest() + ".json")
        if not path.exists():
            # Publish a fully written secret atomically before contacting the CA.
            fd, temporary = tempfile.mkstemp(dir=directory)
            try:
                with os.fdopen(fd, "w") as stream:
                    json.dump({"userId":user_id,"secret":secrets.token_urlsafe(48)}, stream)
                    stream.flush(); os.fsync(stream.fileno())
                try:
                    os.link(temporary, path)
                except FileExistsError:
                    pass
            finally:
                Path(temporary).unlink(missing_ok=True)
        payload = json.loads(path.read_text())
        if payload.get("userId") != user_id or not isinstance(payload.get("secret"), str) or len(payload["secret"]) < 32:
            raise WalletSaveError("identity provisioning state is invalid")
        path.chmod(0o600)
        return payload["secret"]

    def register_user(self, user_id: str) -> Any:
        self._load_sdk()
        if self.identity_available(user_id):
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat
            from hfc.fabric_ca.caservice import Enrollment
            directory = self.settings.wallet_dir / user_id
            try:
                private = load_pem_private_key((directory / "private_sk").read_bytes(),password=None)
                certificate = (directory / "enrollmentCert.pem").read_bytes()
                cert = x509.load_pem_x509_certificate(certificate)
                if private.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo) != cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo):
                    raise ValueError("wallet key and certificate differ")
                return Enrollment(private, certificate, service=self._ca)
            except (OSError, ValueError) as exc:
                raise WalletSaveError("existing Fabric wallet could not be verified") from exc
        try:
            self._ensure_ca_registrar()
            secret = self._provisioning_secret(user_id)
        except (OSError, ValueError) as exc:
            raise WalletSaveError("identity provisioning state is unavailable") from exc
        register_error = None
        try:
            self._ca_registrar.register(user_id, enrollmentSecret=secret, role="client", affiliation="", maxEnrollments=-1)
        except Exception as exc:
            # Register may have succeeded while its response was lost. The same
            # locally retained secret also resumes after an enrollment failure.
            register_error = exc
        try:
            return self._ca.enroll(user_id, secret)
        except Exception as exc:
            if register_error is not None:
                raise FabricCARegisterError("failed to register or resume Fabric identity") from exc
            raise FabricCAEnrollError("failed to enroll Fabric identity; retry the same userId and DID") from exc

    def save_wallet(self, user_id: str, enrollment: Any) -> None:
        try:
            identity = self._wallet_module.Identity(user_id, enrollment)
            identity.CreateIdentity(self._wallet)
            if not self._wallet.exists(user_id):
                raise RuntimeError("wallet entry was not created")
            directory = self.settings.wallet_dir / user_id
            directory.chmod(0o700)
            for name in ("private_sk", "enrollmentCert.pem"):
                (directory / name).chmod(0o600)
            secret_path = self.settings.wallet_dir.parent / "identity-provisioning" / (hashlib.sha256(user_id.encode()).hexdigest()+".json")
            secret_path.unlink(missing_ok=True)
        except Exception as exc:
            raise WalletSaveError(f"failed to save wallet entry for {user_id}: {exc}") from exc

    def delete_wallet(self, user_id: str) -> None:
        path = self.settings.wallet_dir / user_id
        if path.exists():
            shutil.rmtree(path)

    async def get_identity_binding(self, user_id: str) -> dict[str, Any] | None:
        self._load_sdk()
        admin = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=admin,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[user_id],
                cc_name=self.settings.chaincode_name,
                fcn="GetIdentityBinding",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            if f"identity binding not found for userId {user_id}" in str(exc):
                return None
            raise FabricBindError(f"failed to query identity binding: {exc}") from exc
        try:
            if isinstance(result, bytes):
                result = result.decode("utf-8")
            if isinstance(result, str):
                result = json.loads(result)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise FabricBindError(f"invalid identity binding response: {exc}") from exc
        if not isinstance(result, dict):
            raise FabricBindError("invalid identity binding response: expected an object")
        return result

    def identity_available(self, user_id: str) -> bool:
        identity_dir = self.settings.wallet_dir / user_id
        return (
            (identity_dir / "private_sk").exists()
            and (identity_dir / "enrollmentCert.pem").exists()
        )

    def service_identity_available(self) -> bool:
        return self.identity_available(self.settings.admin_identity_name)

    async def submit_data_record(
        self,
        *,
        data_id: str,
        uploader_user_id: str,
        uploader_fabric_identity: str,
        storage_url: str,
        plain_hash: str,
        cipher_hash: str,
        timestamp: str,
        hybrid_ct: dict[str, Any] | None = None,
    ) -> None:
        self._load_sdk()
        user = self._user(uploader_user_id)
        try:
            await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[
                    data_id,
                    uploader_user_id,
                    uploader_fabric_identity,
                    storage_url,
                    plain_hash,
                    cipher_hash,
                    timestamp,
                    json.dumps(hybrid_ct, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False),
                ],
                cc_name=self.settings.chaincode_name,
                fcn="RegisterData",
                wait_for_event=True,
                raise_on_error=True,
            ), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricDataUploadError(f"failed to register data record: {exc}") from exc
    async def submit_bind(self, user_id: str, did: str) -> None:
        self._load_sdk()
        user = self._user(user_id)
        try:
            await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[user_id, did],
                cc_name=self.settings.chaincode_name,
                fcn="BindIdentity",
                wait_for_event=True,
                raise_on_error=True,
            ), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricBindError(f"failed to submit BindIdentity: {exc}") from exc

    async def submit_passport(
        self, user_id: str, passport_hash: str, *, operation: str,
        attribute_hashes: list[str], attribute_registration_tx_id: str,
    ) -> dict[str, Any]:
        self._load_sdk()
        user = self._user(user_id)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[passport_hash, user_id, operation,
                      json.dumps(attribute_hashes, separators=(",", ":")), attribute_registration_tx_id],
                cc_name=self.settings.chaincode_name,
                fcn="RegisterPassport",
                wait_for_event=True,
                raise_on_error=True,
            ), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            if "ATTRIBUTE_REGISTRATION_CHANGED" in str(exc):
                raise FabricOperationError("ATTRIBUTE_REGISTRATION_CHANGED", "registered attributes changed during issuance") from exc
            raise FabricPassportError(f"failed to register passport: {exc}") from exc
        try:
            if isinstance(result, bytes):
                result = result.decode("utf-8")
            if isinstance(result, str):
                result = json.loads(result)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise FabricPassportError("invalid passport registration response") from exc
        if (not isinstance(result, dict) or result.get("userId") != user_id
                or result.get("passportHash") != passport_hash or result.get("operation") != operation
                or result.get("attributeHashes") != attribute_hashes
                or result.get("attributeRegistrationTxId") != attribute_registration_tx_id
                or result.get("status") != "ACTIVE" or type(result.get("version")) is not int or result["version"] < 1
                or not isinstance(result.get("txId"), str) or not re.fullmatch(r"[0-9a-f]{64}", result["txId"])):
            raise FabricPassportError("passport registration response does not match issuance audit")
        return result

    async def get_attribute_key_history(self, user_id: str) -> dict[str, Any]:
        self._load_sdk()
        admin = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=admin,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[user_id], cc_name=self.settings.chaincode_name, fcn="GetAttributeKeyHistory",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricPassportError(f"failed to query attribute key history: {exc}") from exc
        try:
            if isinstance(result, bytes):
                result = result.decode("utf-8")
            if isinstance(result, str):
                result = json.loads(result)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise FabricPassportError("invalid attribute key history response") from exc
        if not isinstance(result, dict):
            raise FabricPassportError("attribute key history response is not an object")
        return result

    async def get_current_passport(self, user_id: str) -> dict[str, Any] | None:
        self._load_sdk()
        user = self._user(user_id)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[],
                cc_name=self.settings.chaincode_name,
                fcn="GetCurrentPassport",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            if "not found" in str(exc).lower():
                return None
            raise FabricPassportError(f"failed to query current passport: {exc}") from exc
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        if isinstance(result, str):
            try:
                parsed = json.loads(result)
            except json.JSONDecodeError as exc:
                raise FabricPassportError(f"invalid passport response: {exc}") from exc
            return parsed if isinstance(parsed, dict) else None
        return result if isinstance(result, dict) else None

    async def check_data_access(self, *, user_id, data_id, passport_hash):
        self._load_sdk()
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=self._user(user_id), channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name], args=[data_id, user_id, passport_hash],
                cc_name=self.settings.chaincode_name, fcn="CheckDataAccess"), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricDataAccessError(f"failed to check data access: {exc}") from exc
        return self._access_json(result)

    async def record_data_access_result(self, *, user_id, data_id, passport_hash, result, error_code):
        self._load_sdk()
        try:
            response = await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=self._user(user_id), channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name], args=[data_id, user_id, passport_hash, result, error_code],
                cc_name=self.settings.chaincode_name, fcn="RecordDataAccessResult",
                wait_for_event=True, raise_on_error=True), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricDataAccessError(f"failed to record access result: {exc}") from exc
        return self._access_json(response)

    @staticmethod
    def _access_json(value):
        try:
            if isinstance(value, bytes): value = value.decode("utf-8")
            if isinstance(value, str): value = json.loads(value)
            if not isinstance(value, dict): raise ValueError()
            return value
        except (ValueError, UnicodeError) as exc:
            raise FabricDataAccessError("invalid data access response") from exc

    async def query_data_with_accesses(self, *, user_id: str, data_id: str) -> dict[str, Any]:
        self._load_sdk()
        user = self._user(user_id)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[data_id, user_id],
                cc_name=self.settings.chaincode_name,
                fcn="GetDataWithAccesses",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            if "not found" in str(exc).lower():
                raise FabricDataQueryError("data record not found") from exc
            raise FabricDataQueryError(f"failed to query data and access records: {exc}") from exc

        if isinstance(result, bytes):
            result = result.decode("utf-8")
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except json.JSONDecodeError as exc:
                raise FabricDataQueryError(f"invalid data query response: {exc}") from exc
        if not isinstance(result, dict):
            raise FabricDataQueryError("data query response is not an object")
        return result

    async def submit_identity_status(self, *, operator_user_id: str, target_user_id: str, status: str, reason: str) -> dict[str, Any]:
        self._load_sdk()
        user = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                # hfc encodes str arguments as Latin-1; pass the signed reason as UTF-8 bytes.
                args=[operator_user_id, target_user_id, status, reason.encode("utf-8")],
                cc_name=self.settings.chaincode_name,
                fcn="SetIdentityStatus",
                wait_for_event=True,
                raise_on_error=True,
            ), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricIdentityStatusError(f"failed to change identity status: {exc}") from exc
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except json.JSONDecodeError as exc:
                raise FabricIdentityStatusError("invalid identity status response") from exc
        if not isinstance(result, dict):
            raise FabricIdentityStatusError("identity status response is not an object")
        return result

    async def submit_identity_attributes(self, *, operator_user_id: str, target_user_id: str, attribute_hashes: list[str]) -> dict[str, Any]:
        self._load_sdk()
        user = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_invoke(
                requestor=user,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[operator_user_id, target_user_id, json.dumps(attribute_hashes, separators=(",", ":"))],
                cc_name=self.settings.chaincode_name,
                fcn="RegisterIdentityAttributes",
                wait_for_event=True,
                raise_on_error=True,
            ), timeout=INVOKE_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricIdentityAttributeError(f"failed to register identity attributes: {exc}") from exc
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except json.JSONDecodeError as exc:
                raise FabricIdentityAttributeError("invalid identity attributes response") from exc
        if not isinstance(result, dict):
            raise FabricIdentityAttributeError("identity attributes response is not an object")
        return result

    async def get_identity_attributes_history(self, user_id: str) -> list[dict[str, Any]]:
        self._load_sdk()
        admin = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=admin,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[user_id],
                cc_name=self.settings.chaincode_name,
                fcn="GetIdentityAttributesHistory",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            raise FabricIdentityAttributeError(f"failed to query identity attributes history: {exc}") from exc
        try:
            if isinstance(result, bytes):
                result = result.decode("utf-8")
            if isinstance(result, str):
                result = json.loads(result)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise FabricIdentityAttributeError("invalid identity attributes history response") from exc
        if not isinstance(result, list):
            raise FabricIdentityAttributeError("identity attributes history response is not an array")
        return result

    async def get_identity_attributes(self, user_id: str) -> dict[str, Any] | None:
        self._load_sdk()
        admin = self._user(self.settings.admin_identity_name)
        try:
            result = await asyncio.wait_for(self._sdk.chaincode_query(
                requestor=admin,
                channel_name=self.settings.channel_name,
                peers=[self.settings.peer_name],
                args=[user_id],
                cc_name=self.settings.chaincode_name,
                fcn="GetIdentityAttributes",
            ), timeout=QUERY_TIMEOUT_SECONDS)
        except Exception as exc:
            if "not found" in str(exc).lower():
                return None
            raise FabricIdentityAttributeError(f"failed to query identity attributes: {exc}") from exc
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except json.JSONDecodeError as exc:
                raise FabricIdentityAttributeError("invalid identity attributes response") from exc
        return result if isinstance(result, dict) else None
