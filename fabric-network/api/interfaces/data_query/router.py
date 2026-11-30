from typing import Any

from fastapi import APIRouter, Response

from .schemas import DataQueryRequestModel, DataQueryResponse
from .service import DataQueryRequest, DataQueryService


def create_router(service: DataQueryService, managed=None) -> APIRouter:
    from ...client_identity import ClientIdentity
    managed = managed or ClientIdentity.for_fabric(service.fabric)
    router = APIRouter()

    @router.post(
        "/api/v1/data/query",
        response_model=DataQueryResponse,
        status_code=200,
    )
    async def query_data(
        payload: DataQueryRequestModel,
        response: Response,
    ) -> dict[str, Any]:
        identity = managed.resolve_identity(payload.didPrivateKey)
        result = await service.query(
            DataQueryRequest(
                user_id=payload.userId,
                data_id=payload.dataId,
                identity=identity,
                start_time=payload.startTime,
                end_time=payload.endTime,
            )
        )
        response.headers["Cache-Control"] = "no-store"
        return {"code": 0, "message": "success", "data": result}

    return router
