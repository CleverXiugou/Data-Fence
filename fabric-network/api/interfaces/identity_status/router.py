from fastapi import APIRouter, Response

from .schemas import IdentityStatusRequestModel, IdentityStatusResponse
from .service import IdentityStatusRequest, IdentityStatusService


def create_router(service: IdentityStatusService, managed=None) -> APIRouter:
    from ...client_identity import ClientIdentity
    managed = managed or ClientIdentity.for_fabric(service.fabric)
    router = APIRouter()

    @router.post("/api/v1/identity-status", response_model=IdentityStatusResponse)
    async def set_identity_status(
        payload: IdentityStatusRequestModel, response: Response,
    ):
        result = await service.change(
            IdentityStatusRequest(
                user_id=payload.userId,
                target_user_id=payload.targetUserId,
                status=payload.status,
                reason=payload.reason,
                identity=managed.resolve_identity(payload.didPrivateKey),
            )
        )
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    return router
