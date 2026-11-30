from pydantic import BaseModel, ConfigDict, Field, StrictStr


class IdentityBindingRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    userId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")


class IdentityBindingData(BaseModel):
    userId: str
    status: str
    did: str
    didPrivateKey: str = Field(repr=False, json_schema_extra={"format": "password"})


class IdentityBindingResponse(BaseModel):
    code: int | str
    message: str
    data: IdentityBindingData | None = None


class IdentityBindingQueryRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    userId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")
    didPrivateKey: StrictStr = Field(min_length=43, max_length=43, repr=False, json_schema_extra={"format": "password"})
    targetUserId: StrictStr = Field(pattern=r"^[A-Za-z0-9_]{1,128}$")


class IdentityBindingQueryData(BaseModel):
    userId: str
    did: str
    identityId: str
    status: str
    boundAt: str


class IdentityBindingQueryResponse(BaseModel):
    code: int | str
    message: str
    data: IdentityBindingQueryData | None = None
