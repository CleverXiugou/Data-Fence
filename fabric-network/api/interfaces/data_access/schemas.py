from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DataAccessRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: str = Field(min_length=1, max_length=128)
    dataId: str = Field(min_length=1, max_length=256)
    didPrivateKey: str = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})
    userKey: dict[str, Any]
