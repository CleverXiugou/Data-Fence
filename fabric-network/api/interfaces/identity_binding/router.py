from fastapi import APIRouter, Response

from .schemas import (
    IdentityBindingQueryRequestModel,
    IdentityBindingQueryResponse,
    IdentityBindingRequestModel,
    IdentityBindingResponse,
)
from .service import IdentityBindingService


def create_router(service: IdentityBindingService, managed=None) -> APIRouter:
    # Lazy import avoids a cycle with the identity binding service.
    from ...client_identity import ClientIdentity
    managed = managed or ClientIdentity.for_service(service)
    router = APIRouter()

    @router.post("/api/v1/identity-bindings", response_model=IdentityBindingResponse)
    async def bind_identity(
        payload: IdentityBindingRequestModel, response: Response,
    ):
        result = await managed.register(payload)
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    @router.post(
        "/api/v1/identity-bindings/query",
        response_model=IdentityBindingQueryResponse,
        responses={
            400: {"description": "Invalid request"},
            401: {"description": "Invalid DID private key"},
            403: {"description": "Caller has no active matching identity binding"},
            404: {"description": "Identity binding not found"},
            502: {"description": "Fabric query failed or returned invalid data"},
        },
    )
    async def query_identity_binding(
        payload: IdentityBindingQueryRequestModel, response: Response,
    ):
        result = await service.query(
            payload.userId, managed.resolve_identity(payload.didPrivateKey), payload.targetUserId,
        )
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    return router
