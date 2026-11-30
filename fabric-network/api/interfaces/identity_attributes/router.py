from fastapi import APIRouter, Response

from .schemas import (
    IdentityAttributesHistoryRequestModel,
    IdentityAttributesHistoryResponse,
    IdentityAttributesRequestModel,
    IdentityAttributesResponse,
)
from .service import IdentityAttributesRequest, IdentityAttributesService


def create_router(service: IdentityAttributesService, managed=None) -> APIRouter:
    from ...client_identity import ClientIdentity
    managed = managed or ClientIdentity.for_fabric(service.fabric)
    router = APIRouter()

    @router.post("/api/v1/identity-attributes", response_model=IdentityAttributesResponse)
    async def register_identity_attributes(payload: IdentityAttributesRequestModel, response: Response):
        result = await service.register(IdentityAttributesRequest(
            user_id=payload.userId,
            did_identity=managed.resolve_identity(payload.didPrivateKey),
            target_user_id=payload.targetUserId,
            attributes=payload.attributes,
        ))
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    @router.post(
        "/api/v1/identity-attributes/history",
        response_model=IdentityAttributesHistoryResponse,
        responses={
            400: {"description": "Invalid request"},
            401: {"description": "Invalid DID private key"},
            403: {"description": "Caller has no active matching identity binding"},
            502: {"description": "Fabric history query failed or returned invalid data"},
        },
    )
    async def query_identity_attributes_history(
        payload: IdentityAttributesHistoryRequestModel, response: Response,
    ):
        result = await service.history(
            payload.userId, managed.resolve_identity(payload.didPrivateKey), payload.targetUserId,
        )
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    return router
