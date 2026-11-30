import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ...did_auth import DIDIdentity
from ...errors import FabricOperationError, IdentityAttributeError


USER_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,128}$")
ATTRIBUTE_RE = re.compile(r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class IdentityAttributesRequest:
    user_id: str
    did_identity: DIDIdentity
    target_user_id: str
    attributes: list[str]


class IdentityAttributesService:
    def __init__(self, fabric: Any):
        self.fabric = fabric

    async def history(self, caller_user_id: str, caller_identity: DIDIdentity, target_user_id: str) -> dict[str, Any]:
        if not isinstance(caller_user_id, str) or not USER_ID_RE.fullmatch(caller_user_id):
            raise IdentityAttributeError("INVALID_REQUEST", "userId is invalid")
        if not isinstance(target_user_id, str) or not USER_ID_RE.fullmatch(target_user_id):
            raise IdentityAttributeError("INVALID_REQUEST", "targetUserId is invalid")
        try:
            binding = await self.fabric.get_identity_binding(caller_user_id)
        except FabricOperationError as exc:
            raise IdentityAttributeError("FABRIC_IDENTITY_BINDING_QUERY_FAILED", exc.message, 502) from exc
        if not binding:
            raise IdentityAttributeError("FABRIC_IDENTITY_NOT_BOUND", "caller has no Fabric identity binding", 403)
        if (not isinstance(binding, dict) or binding.get("userId") != caller_user_id
                or not isinstance(binding.get("did"), str) or not binding["did"].strip()
                or binding.get("status") not in ("ACTIVE", "INACTIVE")):
            raise IdentityAttributeError("INVALID_FABRIC_RESPONSE", "caller identity binding is invalid", 502)
        if binding.get("status") != "ACTIVE":
            raise IdentityAttributeError("FABRIC_IDENTITY_INACTIVE", "caller Fabric identity binding is not ACTIVE", 403)
        if binding.get("did") != caller_identity.did:
            raise IdentityAttributeError("DID_BINDING_MISMATCH", "DID private key does not match userId", 403)
        try:
            records = await self.fabric.get_identity_attributes_history(target_user_id)
        except FabricOperationError as exc:
            raise IdentityAttributeError("FABRIC_IDENTITY_ATTRIBUTES_HISTORY_FAILED", exc.message, 502) from exc

        result = []
        previous_time = None
        transaction_ids = set()
        try:
            if not isinstance(records, list):
                raise ValueError("history must be an array")
            for record in records:
                if not isinstance(record, dict) or record.get("userId") != target_user_id:
                    raise ValueError("history record does not match userId")
                operator = record.get("operatorUserId")
                if not isinstance(operator, str) or not USER_ID_RE.fullmatch(operator):
                    raise ValueError("invalid history operator")
                hashes, tx_id = record.get("attributeHashes"), record.get("txId")
                if (not isinstance(hashes, list) or not hashes
                        or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) for value in hashes)
                        or hashes != sorted(set(hashes))):
                    raise ValueError("invalid history attribute hashes")
                if not isinstance(tx_id, str) or not re.fullmatch(r"[0-9a-f]{64}", tx_id) or tx_id in transaction_ids:
                    raise ValueError("invalid history transaction id")
                updated_at = record.get("updatedAt")
                if not isinstance(updated_at, str):
                    raise ValueError("invalid history timestamp")
                timestamp = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
                if timestamp.utcoffset() != timedelta(0) or (previous_time is not None and timestamp < previous_time):
                    raise ValueError("history timestamps must be UTC and ordered")
                previous_time = timestamp
                transaction_ids.add(tx_id)
                result.append({
                    "targetUserId": target_user_id, "operatorUserId": operator,
                    "attributeHashes": hashes, "updatedAt": updated_at, "txId": tx_id,
                })
        except (TypeError, ValueError) as exc:
            raise IdentityAttributeError("INVALID_FABRIC_RESPONSE", "identity attributes history response is invalid", 502) from exc
        return {"userId": target_user_id, "records": result}

    async def register(self, request: IdentityAttributesRequest) -> dict[str, Any]:
        if not isinstance(request.user_id, str) or not USER_ID_RE.fullmatch(request.user_id):
            raise IdentityAttributeError("INVALID_REQUEST", "userId is invalid")
        if not isinstance(request.did_identity, DIDIdentity):
            raise IdentityAttributeError("DID_PRIVATE_KEY_INVALID", "DID identity is invalid", 401)
        if not isinstance(request.target_user_id, str) or not USER_ID_RE.fullmatch(request.target_user_id):
            raise IdentityAttributeError("INVALID_REQUEST", "targetUserId is invalid")
        attributes = request.attributes
        if (not isinstance(attributes, list) or not attributes
                or any(not isinstance(attr, str) or not ATTRIBUTE_RE.fullmatch(attr) for attr in attributes)
                or len(set(attributes)) != len(attributes)):
            raise IdentityAttributeError("INVALID_REQUEST", "attributes must be a non-empty list of unique full attributes")
        attribute_names = [f"{attr.split(':', 1)[0]}@{attr.rsplit('@', 1)[1]}" for attr in attributes]
        if len(set(attribute_names)) != len(attribute_names):
            raise IdentityAttributeError("INVALID_REQUEST", "attributes cannot repeat a name within one authority")

        try:
            binding = await self.fabric.get_identity_binding(request.user_id)
        except FabricOperationError as exc:
            raise IdentityAttributeError(exc.code, exc.message, 502) from exc
        if not binding or binding.get("status") != "ACTIVE":
            raise IdentityAttributeError("FABRIC_IDENTITY_NOT_BOUND", "caller has no active Fabric identity binding", 403)
        if binding.get("did") != request.did_identity.did:
            raise IdentityAttributeError("DID_BINDING_MISMATCH", "DID private key does not match userId", 403)

        try:
            hashes = sorted(hashlib.sha256(attr.encode("utf-8")).hexdigest() for attr in attributes)
            record = await self.fabric.submit_identity_attributes(
                operator_user_id=request.user_id,
                target_user_id=request.target_user_id,
                attribute_hashes=hashes,
            )
        except FabricOperationError as exc:
            raise IdentityAttributeError(exc.code, exc.message, 502) from exc
        return {
            "operatorUserId": record.get("operatorUserId", request.user_id),
            "targetUserId": request.target_user_id,
            "attributeHashes": record.get("attributeHashes", hashes),
            "updatedAt": record.get("updatedAt"),
            "txId": record.get("txId"),
        }
