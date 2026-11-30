from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class IdentityStatusRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: str = Field(min_length=1, max_length=128)
    targetUserId: str = Field(min_length=1, max_length=128)
    status: Literal["ACTIVE", "INACTIVE"]
    reason: str = Field(min_length=1, max_length=1024)
    didPrivateKey: str = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})


class IdentityStatusData(BaseModel):
    userId: str
    previousStatus: str
    status: str
    reason: str
    operatorUserId: str
    operatorFabricIdentity: str
    timestamp: str
    txId: str


class IdentityStatusResponse(BaseModel):
    code: int | str
    message: str
    data: IdentityStatusData | None = None
