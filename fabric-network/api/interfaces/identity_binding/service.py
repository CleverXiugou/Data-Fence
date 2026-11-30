import asyncio
import re
from typing import Any

from ...did_auth import DIDIdentity
from ...errors import BindingError, FabricOperationError


USER_ID_RE = re.compile(r"^[A-Za-z0-9_]+$")
MAX_USER_ID_LENGTH = 128


class IdentityBindingService:
    def __init__(self, fabric: Any):
        self.fabric = fabric

    async def query(self, caller_user_id: str, caller_identity: DIDIdentity, target_user_id: str) -> dict[str, Any]:
        self.validate_user_id(caller_user_id)
        self.validate_user_id(target_user_id)
        await self._validate_active_caller(caller_user_id, caller_identity)
        try:
            binding = await self.fabric.get_identity_binding(target_user_id)
        except FabricOperationError as exc:
            raise BindingError("FABRIC_IDENTITY_BINDING_QUERY_FAILED", exc.message, 502) from exc

        if binding is None:
            raise BindingError("IDENTITY_BINDING_NOT_FOUND", "identity binding not found for userId " + target_user_id, 404)

        fields = ("userId", "did", "identityId", "status", "boundAt")
        if (
            not isinstance(binding, dict)
            or any(not isinstance(binding.get(field), str) or not binding[field].strip() for field in fields)
            or binding["userId"] != target_user_id
            or binding["status"] not in ("ACTIVE", "INACTIVE")
        ):
            raise BindingError("INVALID_FABRIC_RESPONSE", "identity binding response is incomplete or invalid", 502)
        return {field: binding[field] for field in fields}

    async def _validate_active_caller(self, user_id: str, identity: DIDIdentity) -> None:
        try:
            binding = await self.fabric.get_identity_binding(user_id)
        except FabricOperationError as exc:
            raise BindingError("FABRIC_IDENTITY_BINDING_QUERY_FAILED", exc.message, 502) from exc
        if not binding:
            raise BindingError("FABRIC_IDENTITY_NOT_BOUND", "caller has no Fabric identity binding", 403)
        if (not isinstance(binding, dict) or binding.get("userId") != user_id
                or not isinstance(binding.get("did"), str) or not binding["did"].strip()
                or binding.get("status") not in ("ACTIVE", "INACTIVE")):
            raise BindingError("INVALID_FABRIC_RESPONSE", "caller identity binding is invalid", 502)
        if binding.get("status") != "ACTIVE":
            raise BindingError("FABRIC_IDENTITY_INACTIVE", "caller Fabric identity binding is not ACTIVE", 403)
        if binding.get("did") != identity.did:
            raise BindingError("DID_BINDING_MISMATCH", "DID private key does not match userId", 403)

    async def bind_identity(self, user_id: str, did: str) -> dict[str, Any]:
        try:
            current = await self.fabric.get_identity_binding(user_id)
        except FabricOperationError as exc:
            raise BindingError(exc.code, exc.message, 502) from exc
        if current is not None:
            raise BindingError(
                "IDENTITY_ALREADY_BOUND",
                "userId is already bound; DID private keys cannot be recovered by the server",
                409,
            )

        try:
            enrollment = await asyncio.to_thread(self.fabric.register_user, user_id)
        except FabricOperationError as exc:
            raise BindingError(exc.code, exc.message, 502) from exc

        try:
            await asyncio.to_thread(self.fabric.save_wallet, user_id, enrollment)
        except FabricOperationError as exc:
            raise BindingError(exc.code, exc.message, 500) from exc

        try:
            await self.fabric.submit_bind(user_id, did)
        except FabricOperationError as exc:
            # A lost event response can follow a committed transaction.
            # Keep the enrolled certificate available for a retry.
            try:
                current = await self.fabric.get_identity_binding(user_id)
            except FabricOperationError:
                current = None
            if current is not None:
                if current.get("did") == did:
                    return {"userId": user_id, "did": did, "status": current["status"]}
                raise BindingError("IDENTITY_ALREADY_BOUND", "userId is bound to another DID", 409) from exc
            if "DID already bound" in exc.message or "CERTIFICATE already bound" in exc.message:
                raise BindingError("IDENTITY_ALREADY_BOUND", "DID or Fabric identity belongs to another user", 409) from exc
            raise BindingError(exc.code, exc.message, 502) from exc

        return {"userId": user_id, "did": did, "status": "ACTIVE"}

    @staticmethod
    def validate_user_id(user_id):
        if not isinstance(user_id, str) or not USER_ID_RE.fullmatch(user_id) or len(user_id)>MAX_USER_ID_LENGTH:
            raise BindingError("INVALID_REQUEST", "userId must contain only letters, digits, and underscore")
