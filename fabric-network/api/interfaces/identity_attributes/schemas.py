from pydantic import BaseModel, ConfigDict, Field, StrictStr


class IdentityAttributesRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: str = Field(min_length=1, max_length=128)
    didPrivateKey: str = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})
    targetUserId: str = Field(min_length=1, max_length=128)
    attributes: list[str] = Field(min_length=1)


class IdentityAttributesData(BaseModel):
    operatorUserId: str
    targetUserId: str
    attributeHashes: list[str]
    updatedAt: str
    txId: str


class IdentityAttributesResponse(BaseModel):
    code: int | str
    message: str
    data: IdentityAttributesData | None = None


class IdentityAttributesHistoryRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")
    didPrivateKey: StrictStr = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})
    targetUserId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")


class IdentityAttributesHistoryData(BaseModel):
    userId: str
    records: list[IdentityAttributesData]


class IdentityAttributesHistoryResponse(BaseModel):
    code: int | str
    message: str
    data: IdentityAttributesHistoryData | None = None
