from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import uuid4

from ...did_auth import DIDIdentity
from ...encryption import EncryptionError, EncryptionOptions, EncryptionProvider
from ...errors import DataUploadError, FabricOperationError


USER_ID_RE = re.compile(r"^[A-Za-z0-9_]+$")
MAX_USER_ID_LENGTH = 128


class DataUploadService:
    def __init__(self, fabric: Any, encryption: EncryptionProvider):
        self.fabric = fabric
        self.encryption = encryption

    async def upload(
        self,
        *,
        user_id: str,
        file_bytes: bytes,
        file_name: str | None,
        identity: DIDIdentity,
        encryption_options: Mapping[str, object] | None = None,
    ) -> dict[str, Any]:
        self._validate_request(user_id, file_bytes)

        try:
            binding = await self.fabric.get_identity_binding(user_id)
        except FabricOperationError as exc:
            raise DataUploadError(exc.code, exc.message, 502) from exc

        if not binding:
            raise DataUploadError(
                "FABRIC_IDENTITY_NOT_BOUND",
                "userId has no Fabric identity binding",
                403,
            )
        if binding.get("did") != identity.did:
            raise DataUploadError(
                "DID_NOT_BOUND",
                "didPrivateKey does not match the Fabric binding",
                403,
            )
        if binding.get("status") != "ACTIVE":
            raise DataUploadError(
                "FABRIC_IDENTITY_INACTIVE",
                "Fabric identity binding is not ACTIVE",
                403,
            )

        uploader_identity = binding.get("identityId")
        if not uploader_identity:
            raise DataUploadError(
                "FABRIC_IDENTITY_UNAVAILABLE",
                "bound Fabric identity is missing",
                503,
            )

        try:
            identity_available = await asyncio.to_thread(
                self.fabric.identity_available, user_id
            )
        except FabricOperationError as exc:
            raise DataUploadError(exc.code, exc.message, 503) from exc
        if not identity_available:
            raise DataUploadError(
                "FABRIC_IDENTITY_UNAVAILABLE",
                "server-side Fabric identity is unavailable",
                503,
            )

        try:
            protected = await asyncio.to_thread(
                self.encryption.encrypt_and_store,
                file_bytes,
                file_name=file_name,
                options=EncryptionOptions(encryption_options or {}),
            )
        except EncryptionError as exc:
            raise DataUploadError(
                "STORAGE_UPLOAD_FAILED" if exc.status_code == 502 else "ENCRYPTION_FAILED",
                str(exc),
                exc.status_code,
            ) from exc

        data_id = f"data-{uuid4().hex}"
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        hybrid_ct = protected.metadata.get("hybrid_ct")
        try:
            await self.fabric.submit_data_record(
                data_id=data_id,
                uploader_user_id=user_id,
                uploader_fabric_identity=uploader_identity,
                storage_url=protected.storage_url,
                plain_hash=protected.plain_hash,
                cipher_hash=protected.cipher_hash,
                timestamp=timestamp,
                hybrid_ct=hybrid_ct,
            )
        except FabricOperationError as exc:
            raise DataUploadError(exc.code, exc.message, 502) from exc

        result = {
            "dataId": data_id,
            "uploaderUserId": user_id,
            "storageUrl": protected.storage_url,
            "timestamp": timestamp,
            "policyStr": (encryption_options or {}).get("policy_str"),
            "hybridCt": hybrid_ct,
        }
        return result

    @staticmethod
    def _validate_request(user_id: str, file_bytes: bytes) -> None:
        if (
            not user_id
            or len(user_id) > MAX_USER_ID_LENGTH
            or not USER_ID_RE.fullmatch(user_id)
        ):
            raise DataUploadError(
                "INVALID_REQUEST",
                "userId must contain only letters, digits, and underscore",
            )
        if not file_bytes:
            raise DataUploadError("INVALID_REQUEST", "file is required")
