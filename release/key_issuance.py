"""Issue a device-owned attribute key and register its passport on Fabric."""
from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections import defaultdict
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Response
from pydantic import BaseModel, ConfigDict, Field, StrictStr

from api.errors import FabricOperationError, PassportError

class KeyIssuanceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    userId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")
    operation: Literal["ISSUE", "UPDATE", "REVOKE"]
    attributes: list[StrictStr] = Field(min_length=1)
    didPrivateKey: StrictStr = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})

class PassportConfirmation(BaseModel):
    passportHash: str
    status: Literal["REGISTERED"]


class KeyIssuanceData(BaseModel):
    user_key: dict[str, Any]
    passport: PassportConfirmation


class KeyIssuanceResponse(BaseModel):
    code: int | str
    message: str
    data: KeyIssuanceData


class NativeKeyIssuer:
    def __init__(self, native_app):
        self.app = native_app

    async def issue(self, uid, operation, attributes, issued_at):
        suffix = {"ISSUE": "keygen", "UPDATE": "key-update", "REVOKE": "key-revoke"}[operation]
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, raise_app_exceptions=False), base_url="http://dacf.internal") as client:
            result = await client.post("/v1/algorithm/"+suffix, json={"gid": uid, "attributes": attributes, "time": issued_at})
        try:
            body = result.json()
        except ValueError as exc:
            raise PassportError("INVALID_DACF_RESPONSE", "attribute key issuer returned an invalid response", 502) from exc
        if result.status_code not in (200, 201):
            message = body.get("error", {}).get("message", "attribute key issuance failed")
            raise PassportError("ATTRIBUTE_KEY_ISSUANCE_FAILED", message, result.status_code)
        key = body.get("user_key")
        if not isinstance(key, dict) or key.get("gid") != uid or not isinstance(key.get("access_pass"), str) or not re.fullmatch(r"[1-9][0-9]{0,77}", key["access_pass"]):
            raise PassportError("INVALID_DACF_RESPONSE", "attribute key issuer returned an incomplete key", 502)
        return key


class KeyIssuanceService:
    def __init__(self, fabric, managed, issuer, clock=time.time):
        self.fabric, self.managed, self.issuer = fabric, managed, issuer
        self.clock = clock
        self._user_locks = defaultdict(asyncio.Lock)

    async def issue(self, request: KeyIssuanceRequest):
        identity = self.managed.resolve_identity(request.didPrivateKey)
        if len(set(request.attributes)) != len(request.attributes) or any(not item or len(item)>256 for item in request.attributes):
            raise PassportError("INVALID_ATTRIBUTES", "attributes must be distinct nonempty strings of at most 256 characters", 400)
        async with self._user_locks[request.userId]:
            try:
                binding = await self.fabric.get_identity_binding(request.userId)
                if not binding or binding.get("did") != identity.did:
                    raise PassportError("DID_BINDING_MISMATCH", "userId and DID must have an existing Fabric binding", 403)
                if binding.get("status") != "ACTIVE":
                    raise PassportError("FABRIC_IDENTITY_INACTIVE", "Fabric identity binding is not ACTIVE", 403)
                registered = await self.fabric.get_identity_attributes(request.userId)
                if not registered:
                    raise PassportError("ATTRIBUTES_NOT_REGISTERED", "user has no registered on-chain attributes", 403)
                requested_hashes = sorted(hashlib.sha256(value.encode("utf-8")).hexdigest() for value in request.attributes)
                registered_hashes = registered.get("attributeHashes")
                if (registered.get("userId") != request.userId
                        or not isinstance(registered_hashes, list)
                        or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) for value in registered_hashes)
                        or sorted(registered_hashes) != requested_hashes):
                    raise PassportError("ATTRIBUTE_SET_MISMATCH", "requested attributes do not match the complete on-chain attribute set", 403)
                attribute_registration_tx_id = registered.get("txId")
                if not isinstance(attribute_registration_tx_id, str) or not re.fullmatch(r"[0-9a-f]{64}", attribute_registration_tx_id):
                    raise PassportError("INVALID_FABRIC_RESPONSE", "attribute registration transaction id is invalid", 502)
                if not await asyncio.to_thread(self.fabric.identity_available, request.userId):
                    raise PassportError("FABRIC_IDENTITY_UNAVAILABLE", "server-side Fabric identity is unavailable", 503)
            except FabricOperationError as exc:
                raise PassportError(exc.code, exc.message, 503) from exc
            issued_at = int(self.clock())
            key = await self.issuer.issue(request.userId, request.operation, request.attributes, issued_at)
            digest = hashlib.sha256(key["access_pass"].encode("utf-8")).hexdigest()
            try:
                await self.fabric.submit_passport(
                    request.userId, digest, operation=request.operation,
                    attribute_hashes=requested_hashes,
                    attribute_registration_tx_id=attribute_registration_tx_id,
                )
            except FabricOperationError as exc:
                if exc.code == "ATTRIBUTE_REGISTRATION_CHANGED":
                    raise PassportError(exc.code, "attributes changed during issuance; retry with the current registered attributes", 409) from exc
                raise PassportError("PASSPORT_REGISTRATION_FAILED", "passport registration failed", 502) from exc
            data = {"user_key": key, "passport": {"passportHash": digest, "status": "REGISTERED"}}
            return 200, {"code": 0, "message": "success", "data": data}

def create_router(service):
    router = APIRouter()
    @router.post("/api/v1/attribute-keys/issue", response_model=KeyIssuanceResponse,
                 tags=["Attribute keys"], summary="Issue an attribute key and register its passport",
                 responses={400: {"description": "Invalid request"}, 401: {"description": "Invalid DID private key"},
                            403: {"description": "Inactive or unbound identity, attributes not registered, or requested attributes differ from the on-chain set"},
                            409: {"description": "Attribute registration changed during issuance"},
                            502: {"description": "Passport registration failed"},
                            503: {"description": "Fabric identity or attribute query unavailable"}})
    async def issue_attribute_key(payload: KeyIssuanceRequest, response: Response) -> dict[str, Any]:
        status, body = await service.issue(payload)
        response.status_code = status
        response.headers["Cache-Control"] = "no-store"
        return body
    return router
