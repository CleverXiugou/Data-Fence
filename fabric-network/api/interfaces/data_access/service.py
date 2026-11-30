from __future__ import annotations

import asyncio
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from ...did_auth import DIDIdentity
from ...errors import DataAccessError, FabricOperationError


USER_ID_RE = re.compile(r"^[A-Za-z0-9_]+$")
PASSPORT_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ACCESS_PASS_RE = re.compile(r"^[0-9]{1,78}$")
MAX_USER_ID_LENGTH = 128
MAX_DATA_ID_LENGTH = 256


def validate_user_key_json(value: Any, *, message: str) -> None:
    """Validate the JSON values supported by the attribute key format."""
    if isinstance(value, str):
        if not any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            return
    elif value is None or isinstance(value, bool):
        return
    elif type(value) is int and abs(value) <= 9007199254740991:
        return
    elif isinstance(value, list):
        for item in value:
            validate_user_key_json(item, message=message)
        return
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise DataAccessError("USER_KEY_INVALID", message)
            validate_user_key_json(item, message=message)
        return
    raise DataAccessError("USER_KEY_INVALID", message)


def derive_passport_hash(user_key: Any) -> str:
    if not isinstance(user_key, dict):
        raise DataAccessError("USER_KEY_INVALID", "userKey must be an object", 400)
    access_pass = user_key.get("access_pass")
    if not isinstance(access_pass, str) or not ACCESS_PASS_RE.fullmatch(access_pass):
        raise DataAccessError(
            "USER_KEY_INVALID",
            "userKey.access_pass must be a decimal string",
            400,
        )
    return hashlib.sha256(access_pass.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DataAccessRequest:
    user_id: str
    data_id: str
    passport_hash: str
    identity: DIDIdentity


class DataAccessService:
    def __init__(self, fabric: Any):
        self.fabric = fabric

    async def validate_identity(self, request):
        try:
            binding = await self.fabric.get_identity_binding(request.user_id)
        except FabricOperationError as exc:
            raise DataAccessError(exc.code, exc.message, 502) from exc

        if not binding:
            raise DataAccessError(
                "FABRIC_IDENTITY_NOT_BOUND",
                "userId has no Fabric identity binding",
                403,
            )
        if binding.get("status") != "ACTIVE":
            raise DataAccessError(
                "FABRIC_IDENTITY_INACTIVE",
                "Fabric identity binding is not ACTIVE",
                403,
            )

        if binding.get("did") != request.identity.did:
            raise DataAccessError(
                "DID_BINDING_MISMATCH",
                "didPrivateKey does not match the bound user identity",
                403,
            )

        try:
            identity_available = await asyncio.to_thread(
                self.fabric.identity_available, request.user_id
            )
        except FabricOperationError as exc:
            raise DataAccessError(exc.code, exc.message, 503) from exc
        if not identity_available:
            raise DataAccessError(
                "FABRIC_IDENTITY_UNAVAILABLE",
                "server-side Fabric identity is unavailable",
                503,
            )

    async def check_file(self, request):
        passport_hash = request.passport_hash.lower()
        try:
            result = await self.fabric.check_data_access(
                user_id=request.user_id,
                data_id=request.data_id,
                passport_hash=passport_hash,
            )
        except FabricOperationError as exc:
            message = exc.message.lower()
            if "passport is not the current active passport" in message:
                raise DataAccessError("PASSPORT_NOT_CURRENT", "passport is not the current active passport", 403) from exc
            if "current passport not found" in message:
                raise DataAccessError("PASSPORT_NOT_REGISTERED", "user has no registered passport", 403) from exc
            if "data record not found" in message:
                raise DataAccessError("DATA_NOT_FOUND", "dataId does not exist", 404) from exc
            if "identity binding is not active" in message:
                raise DataAccessError("FABRIC_IDENTITY_INACTIVE", "Fabric identity binding is not ACTIVE", 403) from exc
            if "transaction identity does not match" in message:
                raise DataAccessError("FABRIC_IDENTITY_MISMATCH", "Fabric identity does not match the bound user", 403) from exc
            raise DataAccessError(exc.code, exc.message, 502) from exc

        if not isinstance(result, dict) or result.get("dataId") != request.data_id:
            raise DataAccessError("INVALID_FABRIC_RESPONSE", "data access check returned an invalid file", 502)
        return result

    async def record_result(self, request, result, error_code=""):
        try:
            response = await self.fabric.record_data_access_result(
                user_id=request.user_id, data_id=request.data_id,
                passport_hash=request.passport_hash.lower(), result=result, error_code=error_code)
        except FabricOperationError as exc:
            raise DataAccessError("ACCESS_AUDIT_FAILED", "access result could not be confirmed on Fabric", 502) from exc
        access = response.get("access") if isinstance(response, dict) else None
        if (not isinstance(access, dict) or access.get("userId") != request.user_id
                or access.get("dataId") != request.data_id or access.get("result") != result
                or access.get("errorCode") != error_code or not access.get("timestamp")
                or not access.get("fabricIdentity") or not access.get("txId")):
            raise DataAccessError("ACCESS_AUDIT_FAILED", "access result confirmation was invalid", 502)
        return access

    @staticmethod
    def validate_request(request: DataAccessRequest) -> None:
        if (
            not request.user_id
            or len(request.user_id) > MAX_USER_ID_LENGTH
            or not USER_ID_RE.fullmatch(request.user_id)
        ):
            raise DataAccessError(
                "INVALID_REQUEST",
                "userId must contain only letters, digits, and underscore",
            )
        if (
            not request.data_id
            or len(request.data_id) > MAX_DATA_ID_LENGTH
            or not request.data_id.strip()
        ):
            raise DataAccessError("INVALID_REQUEST", "dataId is required")
        if not request.passport_hash or not PASSPORT_HASH_RE.fullmatch(request.passport_hash):
            raise DataAccessError(
                "INVALID_REQUEST",
                "passportHash must be a 64-character hexadecimal SHA-256 digest",
            )
