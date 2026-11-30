"""Read committed attribute-key issuance audits without exposing private keys."""

from datetime import datetime, timedelta
import re
from typing import Annotated, Literal

from fastapi import APIRouter, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from api.errors import FabricOperationError, PassportError


Digest = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
UserID = Annotated[StrictStr, Field(pattern=r"^[A-Za-z0-9_]{1,128}$")]


class AttributeKeyHistoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    userId: UserID
    didPrivateKey: Annotated[StrictStr, Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})]
    targetUserId: UserID


class AttributeKeyHistoryRecord(BaseModel):
    operation: Literal["ISSUE", "UPDATE", "REVOKE"]
    version: StrictInt = Field(ge=1)
    passportHash: Digest
    attributeHashes: list[Digest] = Field(min_length=1)
    attributeRegistrationTxId: Digest
    issuedAt: StrictStr
    txId: Digest
    isCurrent: StrictBool

    @field_validator("attributeHashes")
    @classmethod
    def validate_hashes(cls, values):
        if values != sorted(set(values)):
            raise ValueError("attribute hashes must be sorted and unique")
        return values

    @field_validator("issuedAt")
    @classmethod
    def validate_time(cls, value):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() != timedelta(0):
            raise ValueError("issuance time must be UTC")
        return value


class AttributeKeyHistoryData(BaseModel):
    userId: UserID
    records: list[AttributeKeyHistoryRecord]

    @model_validator(mode="after")
    def validate_versions(self):
        transaction_ids = set()
        for index, record in enumerate(self.records):
            if record.version != index + 1 or record.isCurrent != (index == len(self.records) - 1):
                raise ValueError("history versions or current marker are inconsistent")
            if record.txId in transaction_ids:
                raise ValueError("duplicate issuance transaction")
            transaction_ids.add(record.txId)
        return self


class AttributeKeyHistoryResponse(BaseModel):
    code: int | str
    message: str
    data: AttributeKeyHistoryData | None = None


class AttributeKeyHistoryService:
    def __init__(self, fabric):
        self.fabric = fabric

    async def history(self, caller_user_id: str, caller_identity, target_user_id: str):
        if not isinstance(caller_user_id, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,128}", caller_user_id):
            raise PassportError("INVALID_REQUEST", "userId is invalid")
        if not isinstance(target_user_id, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,128}", target_user_id):
            raise PassportError("INVALID_REQUEST", "targetUserId is invalid")
        try:
            binding = await self.fabric.get_identity_binding(caller_user_id)
        except FabricOperationError as exc:
            raise PassportError("FABRIC_IDENTITY_BINDING_QUERY_FAILED", exc.message, 502) from exc
        if not binding:
            raise PassportError("FABRIC_IDENTITY_NOT_BOUND", "caller has no Fabric identity binding", 403)
        if (not isinstance(binding, dict) or binding.get("userId") != caller_user_id
                or not isinstance(binding.get("did"), str) or not binding["did"].strip()
                or binding.get("status") not in ("ACTIVE", "INACTIVE")):
            raise PassportError("INVALID_FABRIC_RESPONSE", "caller identity binding is invalid", 502)
        if binding.get("status") != "ACTIVE":
            raise PassportError("FABRIC_IDENTITY_INACTIVE", "caller Fabric identity binding is not ACTIVE", 403)
        if binding.get("did") != caller_identity.did:
            raise PassportError("DID_BINDING_MISMATCH", "DID private key does not match userId", 403)
        try:
            raw = await self.fabric.get_attribute_key_history(target_user_id)
        except FabricOperationError as exc:
            raise PassportError("FABRIC_ATTRIBUTE_KEY_HISTORY_FAILED", exc.message, 502) from exc
        try:
            data = AttributeKeyHistoryData.model_validate(raw, strict=True)
            if data.userId != target_user_id:
                raise ValueError("history does not match requested targetUserId")
        except (ValidationError, ValueError) as exc:
            raise PassportError("INVALID_FABRIC_RESPONSE", "attribute key history response is invalid", 502) from exc
        return data.model_dump()


def create_router(service: AttributeKeyHistoryService, managed):
    router = APIRouter()

    @router.post(
        "/api/v1/attribute-keys/history", response_model=AttributeKeyHistoryResponse,
        tags=["Attribute keys"], summary="Read attribute key issuance history",
        responses={400: {"description": "Invalid request"},
                   401: {"description": "Invalid DID private key"},
                   403: {"description": "Caller has no active matching identity binding"},
                   502: {"description": "Fabric history query failed or returned invalid data"}},
    )
    async def query_attribute_key_history(payload: AttributeKeyHistoryRequest, response: Response):
        identity = managed.resolve_identity(payload.didPrivateKey)
        result = await service.history(payload.userId, identity, payload.targetUserId)
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    return router
