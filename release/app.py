"""One upload endpoint joining DID, DACF encryption, and Fabric registration."""

from __future__ import annotations

import os
import sqlite3
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, File, Form, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

RELEASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = RELEASE_DIR.parent
FABRIC_API_DIR = PROJECT_DIR / "fabric-network"
CRYPTO_MODULE_DIR = PROJECT_DIR / "crypto-module"
if str(FABRIC_API_DIR) not in sys.path:
    sys.path.insert(0, str(FABRIC_API_DIR))

from api.config import Settings  # noqa: E402
from api.errors import BindingError, DataUploadError
from api.client_identity import ClientIdentity  # noqa: E402
from api.fabric_service import FabricService  # noqa: E402
from api.interfaces.data_upload.service import DataUploadService  # noqa: E402

from .dacf_adapter import DacfEncryptionProvider  # noqa: E402


def _encryption_provider() -> DacfEncryptionProvider:
    data_dir = Path(os.getenv("DACF_DATA_DIR", str(RELEASE_DIR / ".state" / "dacf-service")))
    return DacfEncryptionProvider(CRYPTO_MODULE_DIR, data_dir)


async def _read_upload(file: UploadFile, max_bytes: int) -> bytes:
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise DataUploadError("UPLOAD_TOO_LARGE", "file exceeds DACF_MAX_BYTES", 413)
    return content


def create_app(
    fabric_service: Any = None, encryption_provider: DacfEncryptionProvider | None = None,
) -> FastAPI:
    settings = Settings.from_env()
    fabric = fabric_service if fabric_service is not None else FabricService(settings)
    encryption = encryption_provider if encryption_provider is not None else _encryption_provider()
    service = DataUploadService(fabric=fabric, encryption=encryption)
    managed = ClientIdentity.for_fabric(fabric)
    router = APIRouter()

    @router.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.post("/api/v1/data/upload", status_code=201)
    async def upload_data(
        userId: str = Form(...),
        didPrivateKey: str = Form(..., min_length=43, max_length=43, json_schema_extra={"format": "password"}),
        policyStr: str = Form(...),
        file: UploadFile = File(...),
    ) -> dict[str, Any]:
        identity = managed.resolve_identity(didPrivateKey)
        if not policyStr.strip():
            raise DataUploadError("INVALID_REQUEST", "policyStr is required")

        result = await service.upload(
            user_id=userId,
            file_bytes=await _read_upload(file, encryption.max_bytes),
            file_name=file.filename,
            identity=identity,
            encryption_options={"policy_str": policyStr, "do_id": userId},
        )
        return {"code": 0, "message": "success", "data": result}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            encryption.close()

    app = FastAPI(title="Release Data Upload Integration API", version="0.3.0", lifespan=lifespan)
    app.state.client_identity = managed
    app.state.encryption = encryption
    app.state.fabric = fabric

    @app.exception_handler(BindingError)
    async def client_identity_error_handler(_, exc: BindingError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"code": exc.code, "message": exc.message, "data": None})

    @app.exception_handler(DataUploadError)
    async def data_upload_error_handler(_, exc: DataUploadError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "message": exc.message, "data": None},
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_error_handler(_, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"code": "INVALID_REQUEST", "message": "; ".join(".".join(str(item) for item in error["loc"])+": "+error["msg"] for error in exc.errors()), "data": None},
        )

    @app.exception_handler(sqlite3.Error)
    async def state_storage_error_handler(_, exc):
        return JSONResponse(status_code=503, content={"code":"STATE_STORAGE_UNAVAILABLE","message":"service storage is unavailable","data":None},headers={"Cache-Control":"no-store"})

    app.add_exception_handler(OSError,state_storage_error_handler)
    from api.http_guard import RequestGuard
    app.add_middleware(RequestGuard,upload_bytes=encryption.max_bytes)
    app.include_router(router)
    return app


app = create_app()
