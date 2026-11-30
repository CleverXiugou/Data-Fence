import asyncio
import re
from dataclasses import dataclass
from typing import Any

from ...did_auth import DIDIdentity
from ...errors import FabricOperationError, IdentityStatusError


@dataclass(frozen=True)
class IdentityStatusRequest:
    user_id: str
    target_user_id: str
    status: str
    reason: str
    identity: DIDIdentity


class IdentityStatusService:
    def __init__(self, fabric: Any):
        self.fabric = fabric

    async def change(self, request: IdentityStatusRequest) -> dict[str, Any]:
        if (not isinstance(request.user_id, str)
            or len(request.user_id) > 128
            or not re.fullmatch(r"[A-Za-z0-9_]+", request.user_id)):
            raise IdentityStatusError("INVALID_REQUEST", "userId is invalid")
        if (not isinstance(request.target_user_id, str)
            or len(request.target_user_id) > 128
            or not re.fullmatch(r"[A-Za-z0-9_]+", request.target_user_id)):
            raise IdentityStatusError("INVALID_REQUEST", "targetUserId is invalid")
        if request.status not in ("ACTIVE", "INACTIVE"):
            raise IdentityStatusError("INVALID_REQUEST", "status must be ACTIVE or INACTIVE")
        if not isinstance(request.reason, str) or not request.reason.strip() or len(request.reason) > 1024:
            raise IdentityStatusError("INVALID_REQUEST", "reason is required and must be at most 1024 characters")

        try:
            binding = await self.fabric.get_identity_binding(request.user_id)
        except FabricOperationError as exc:
            raise IdentityStatusError(exc.code, exc.message, 502) from exc
        if not binding:
            raise IdentityStatusError("FABRIC_IDENTITY_NOT_BOUND", "operator binding is missing", 403)
        if binding.get("status") != "ACTIVE":
            raise IdentityStatusError("FABRIC_IDENTITY_INACTIVE", "operator binding is inactive", 403)
        if binding.get("did") != request.identity.did:
            raise IdentityStatusError("DID_BINDING_MISMATCH", "DID does not match the operator binding", 403)
        try:
            available = await asyncio.to_thread(self.fabric.service_identity_available)
            if not available:
                raise IdentityStatusError("FABRIC_IDENTITY_UNAVAILABLE", "service Fabric identity is unavailable", 503)
            return await self.fabric.submit_identity_status(
                operator_user_id=request.user_id, target_user_id=request.target_user_id,
                status=request.status, reason=request.reason,
            )
        except FabricOperationError as exc:
            raise IdentityStatusError(exc.code, exc.message, 502) from exc
