"""Authenticate, decrypt in the server, then commit the outcome before responding."""
from __future__ import annotations
import asyncio
import re
from urllib.parse import quote
from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response
from .app import app
from api.encryption import EncryptionError
from api.errors import DataAccessError
from api.interfaces.data_access.schemas import DataAccessRequestModel
from api.interfaces.data_access.service import (
    DataAccessRequest,
    DataAccessService,
    derive_passport_hash,
    validate_user_key_json,
)

_CIPHERTEXT_URL = re.compile(r"^api://ciphertexts/[0-9a-f]{32}$")


def install_data_access(current_app):
    fabric, encryption = current_app.state.fabric, current_app.state.encryption
    managed = current_app.state.client_identity
    service = DataAccessService(fabric)
    router = APIRouter()

    @router.post("/api/v1/data/access", response_class=Response, tags=["Data"],
        summary="Decrypt a file and record SUCCESS or FAILED on Fabric",
        responses={200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}, "description": "Decrypted file; successful audit committed"},
                   400: {"description": "Invalid request or attribute key"},
                   401: {"description": "Invalid DID private key"},
                   403: {"description": "Inactive identity, invalid passport or decryption denied"},
                   404: {"description": "Data or ciphertext not found"},
                   409: {"description": "Integrity failure"},
                   500: {"description": "Decryption processing failed"},
                   502: {"description": "Fabric check or audit confirmation failed"},
                   503: {"description": "Decryption or storage unavailable"}})
    async def access_data(payload: DataAccessRequestModel):
        identity = managed.resolve_identity(payload.didPrivateKey)
        validate_user_key_json(payload.userKey, message="attribute key is not valid JSON")
        passport_hash = derive_passport_hash(payload.userKey)
        request = DataAccessRequest(payload.userId, payload.dataId, passport_hash, identity)
        # Check the DID binding before processing the supplied attribute private key.
        service.validate_request(request)
        await service.validate_identity(request)
        await asyncio.to_thread(encryption.validate_user_key, payload.userKey,
                                user_id=payload.userId, passport_hash=passport_hash)
        record = await service.check_file(request)
        failure = None
        try:
            storage_url = record.get("storageUrl")
            if not isinstance(storage_url, str) or not _CIPHERTEXT_URL.fullmatch(storage_url):
                raise DataAccessError("UNSUPPORTED_STORAGE_URL", "unsupported ciphertext storage address", 409)
            restored = await asyncio.to_thread(encryption.decrypt_file, user_key=payload.userKey, record=record)
        except DataAccessError as exc:
            failure = exc
        except EncryptionError as exc:
            codes = {404: "CIPHERTEXT_NOT_FOUND", 409: "CIPHERTEXT_INTEGRITY_FAILED", 503: "CIPHERTEXT_STORAGE_UNAVAILABLE"}
            failure = DataAccessError(codes.get(exc.status_code, "CIPHERTEXT_RETRIEVAL_FAILED"),
                                      "ciphertext could not be retrieved or validated", exc.status_code)
        except Exception:
            failure = DataAccessError("DECRYPTION_FAILED", "server could not decrypt the file", 500)
        if failure:
            access = await service.record_result(request, "FAILED", failure.code)
            return JSONResponse(status_code=failure.status_code, content={"code": failure.code,
                "message": failure.message, "data": {"access": access}}, headers={"Cache-Control": "no-store"})
        access = await service.record_result(request, "SUCCESS")
        return Response(content=restored.content, media_type="application/octet-stream", headers={
            "Content-Disposition": "attachment; filename*=UTF-8''" + quote(restored.filename, safe=""),
            "Cache-Control": "no-store", "X-Data-Id": payload.dataId,
            "X-Access-Result": "SUCCESS", "X-Access-TxId": access["txId"]})

    @current_app.exception_handler(DataAccessError)
    async def data_access_error_handler(_, exc):
        return JSONResponse(status_code=exc.status_code,
            content={"code": exc.code, "message": exc.message, "data": None}, headers={"Cache-Control": "no-store"})
    current_app.include_router(router)


install_data_access(app)
