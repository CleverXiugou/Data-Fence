from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictStr


class DataQueryRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: str = Field(min_length=1, max_length=128)
    dataId: str = Field(min_length=1, max_length=256)
    didPrivateKey: str = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})
    startTime: StrictStr | None = Field(
        default=None, max_length=19,
        description="Inclusive access time in Beijing time (UTC+8), YYYY-MM-DD HH:mm:ss; provide with endTime or leave both empty.",
    )
    endTime: StrictStr | None = Field(
        default=None, max_length=19,
        description="Exclusive access time in Beijing time (UTC+8), YYYY-MM-DD HH:mm:ss; must be later than startTime.",
    )


class DataQueryData(BaseModel):
    data: dict[str, Any]
    accesses: list[dict[str, Any]]


class DataQueryResponse(BaseModel):
    code: int | str
    message: str
    data: DataQueryData | None = None
