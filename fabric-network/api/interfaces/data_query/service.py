from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from ...did_auth import DIDIdentity
from ...errors import DataQueryError, FabricOperationError


USER_ID_RE = re.compile(r"^[A-Za-z0-9_]+$")
MAX_USER_ID_LENGTH = 128
MAX_DATA_ID_LENGTH = 256
BEIJING_TIME = timezone(timedelta(hours=8))
QUERY_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
QUERY_TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$")


@dataclass(frozen=True)
class DataQueryRequest:
    user_id: str
    data_id: str
    identity: DIDIdentity
    start_time: str | None = None
    end_time: str | None = None


class DataQueryService:
    def __init__(self, fabric: Any):
        self.fabric = fabric

    async def query(self, request: DataQueryRequest) -> dict[str, Any]:
        self._validate_request(request)
        start, end = self._parse_time_range(request.start_time, request.end_time)

        try:
            binding = await self.fabric.get_identity_binding(request.user_id)
        except FabricOperationError as exc:
            raise DataQueryError(exc.code, exc.message, 502) from exc

        if not binding:
            raise DataQueryError(
                "FABRIC_IDENTITY_NOT_BOUND",
                "userId has no Fabric identity binding",
                403,
            )
        if binding.get("status") != "ACTIVE":
            raise DataQueryError(
                "FABRIC_IDENTITY_INACTIVE",
                "Fabric identity binding is not ACTIVE",
                403,
            )

        if binding.get("did") != request.identity.did:
            raise DataQueryError(
                "DID_BINDING_MISMATCH",
                "didPrivateKey does not match the bound user identity",
                403,
            )

        try:
            identity_available = await asyncio.to_thread(
                self.fabric.identity_available, request.user_id
            )
        except FabricOperationError as exc:
            raise DataQueryError(exc.code, exc.message, 503) from exc
        if not identity_available:
            raise DataQueryError(
                "FABRIC_IDENTITY_UNAVAILABLE",
                "server-side Fabric identity is unavailable",
                503,
            )

        try:
            result = await self.fabric.query_data_with_accesses(
                user_id=request.user_id,
                data_id=request.data_id,
            )
        except FabricOperationError as exc:
            status_code = (
                404
                if exc.code == "FABRIC_DATA_QUERY_FAILED"
                and "not found" in exc.message.lower()
                else 502
            )
            raise DataQueryError(exc.code, exc.message, status_code) from exc

        if not isinstance(result, dict):
            raise DataQueryError(
                "INVALID_FABRIC_RESPONSE",
                "data query response is not an object",
                502,
            )
        data = result.get("data")
        accesses = result.get("accesses")
        if not isinstance(data, dict) or not isinstance(accesses, list):
            raise DataQueryError(
                "INVALID_FABRIC_RESPONSE",
                "data query response is incomplete",
                502,
            )
        return {"data": data, "accesses": self._filter_accesses(accesses, start, end)}

    @staticmethod
    def _parse_time_range(start_time: str | None, end_time: str | None):
        if start_time in (None, "") and end_time in (None, ""):
            return None, None
        if start_time in (None, "") or end_time in (None, ""):
            raise DataQueryError("INVALID_REQUEST", "startTime and endTime must be provided together")
        values = []
        for name, value in (("startTime", start_time), ("endTime", end_time)):
            if not isinstance(value, str) or not QUERY_TIME_RE.fullmatch(value):
                raise DataQueryError("INVALID_REQUEST", f"{name} must use Beijing time in YYYY-MM-DD HH:mm:ss format")
            try:
                values.append(datetime.strptime(value, QUERY_TIME_FORMAT).replace(tzinfo=BEIJING_TIME))
            except ValueError as exc:
                raise DataQueryError("INVALID_REQUEST", f"{name} is not a valid date and time") from exc
        start, end = values
        if start >= end:
            raise DataQueryError("INVALID_REQUEST", "startTime must be earlier than endTime")
        return start, end

    @staticmethod
    def _filter_accesses(accesses, start, end):
        timed_accesses = []
        try:
            for access in accesses:
                if not isinstance(access, dict) or not isinstance(access.get("timestamp"), str):
                    raise ValueError("missing access timestamp")
                # Python 3.10 requires an explicit offset instead of RFC 3339's Z.
                value = access["timestamp"]
                if value.endswith("Z"):
                    value = value[:-1] + "+00:00"
                timestamp = datetime.fromisoformat(value)
                if timestamp.utcoffset() is None:
                    raise ValueError("access timestamp has no timezone")
                timed_accesses.append((timestamp.astimezone(timezone.utc), access))
        except (ValueError, TypeError, OverflowError) as exc:
            raise DataQueryError("INVALID_FABRIC_RESPONSE", "access record timestamp is invalid", 502) from exc
        timed_accesses.sort(key=lambda item: item[0], reverse=True)
        return [access for timestamp, access in timed_accesses
                if start is None or start <= timestamp < end]

    @staticmethod
    def _validate_request(request: DataQueryRequest) -> None:
        if (
            not request.user_id
            or len(request.user_id) > MAX_USER_ID_LENGTH
            or not USER_ID_RE.fullmatch(request.user_id)
        ):
            raise DataQueryError(
                "INVALID_REQUEST",
                "userId must contain only letters, digits, and underscore",
            )
        if (
            not request.data_id
            or len(request.data_id) > MAX_DATA_ID_LENGTH
            or not request.data_id.strip()
        ):
            raise DataQueryError("INVALID_REQUEST", "dataId is required")
