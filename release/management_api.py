"""Management gateway and device-authorized attribute key issuance."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse

from .algorithm_api import app, algorithm_app
from .key_issuance import KeyIssuanceService, NativeKeyIssuer, create_router as issuance_router
from .key_history import AttributeKeyHistoryService, create_router as key_history_router
from api.errors import BindingError, DataQueryError, IdentityAttributeError, IdentityStatusError, PassportError
from api.interfaces.data_query.router import create_router as query_router
from api.interfaces.data_query.service import DataQueryService
from api.interfaces.identity_binding.router import create_router as identity_router
from api.interfaces.identity_binding.service import IdentityBindingService
from api.interfaces.identity_attributes.router import create_router as identity_attributes_router
from api.interfaces.identity_attributes.service import IdentityAttributesService
from api.interfaces.identity_status.router import create_router as status_router
from api.interfaces.identity_status.service import IdentityStatusService

PUBLIC_ALGORITHM_PATHS = (
    "/v1/algorithm/genca",
    "/v1/algorithm/instance",
    "/v1/algorithm/global-setup",
    "/v1/algorithm/auth-setup",
)


delegate = app.state.fabric
app.include_router(identity_router(IdentityBindingService(delegate), managed=app.state.client_identity))
app.include_router(identity_attributes_router(
    IdentityAttributesService(delegate), managed=app.state.client_identity,
))
app.include_router(query_router(DataQueryService(delegate), managed=app.state.client_identity))
app.include_router(status_router(IdentityStatusService(delegate), managed=app.state.client_identity))


async def fabric_error_handler(_: Request, exc) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"code": exc.code, "message": exc.message, "data": None},
        headers={"Cache-Control": "no-store"},
    )


app.add_exception_handler(BindingError, fabric_error_handler)
app.add_exception_handler(IdentityAttributeError, fabric_error_handler)
app.add_exception_handler(PassportError, fabric_error_handler)
app.add_exception_handler(DataQueryError, fabric_error_handler)
app.add_exception_handler(IdentityStatusError, fabric_error_handler)


issuance_service = KeyIssuanceService(delegate, app.state.client_identity, NativeKeyIssuer(algorithm_app))
app.include_router(issuance_router(issuance_service))
app.include_router(key_history_router(AttributeKeyHistoryService(delegate), managed=app.state.client_identity))


class _PublicAlgorithmGateway:
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] not in PUBLIC_ALGORITHM_PATHS:
            response = JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "interface not exposed", "data": None},
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return
        await algorithm_app(scope, receive, send)


app.mount("/", _PublicAlgorithmGateway())
app.openapi_schema = None
_base_openapi = app.openapi


def _referenced_schemas(paths, schemas):
    prefix = "#/components/schemas/"
    referenced = set()
    pending = [paths]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith(prefix):
                name = ref.removeprefix(prefix)
                if name not in referenced:
                    referenced.add(name)
                    pending.append(schemas[name])
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return {name: model for name, model in schemas.items() if name in referenced}


def management_openapi():
    if app.openapi_schema is not None:
        return app.openapi_schema

    schema = _base_openapi()
    for path, operations in schema["paths"].items():
        if not path.startswith("/api/v1/"):
            continue
        responses = operations["post"]["responses"]
        if responses.get("422", {}).get("description") == "Validation Error":
            responses.pop("422")
        if path in {
            "/api/v1/identity-bindings/query",
            "/api/v1/identity-attributes/history",
            "/api/v1/attribute-keys/history",
        }:
            continue
        for code, description in (
            ("400", "Invalid request"),
            ("401", "Invalid DID private key"),
            ("403", "Identity or operation authorization denied"),
            ("409", "Conflicting request"),
            ("502", "Fabric operation failed"),
            ("503", "Identity or storage unavailable"),
        ):
            responses.setdefault(code, {"description": description})

    native_schema = algorithm_app.openapi()
    schema["paths"].update({
        path: native_schema["paths"][path] for path in PUBLIC_ALGORITHM_PATHS
    })
    models = {
        **schema["components"]["schemas"],
        **native_schema["components"]["schemas"],
    }
    schema["components"]["schemas"] = _referenced_schemas(schema["paths"], models)
    app.openapi_schema = schema
    return schema


app.openapi = management_openapi
