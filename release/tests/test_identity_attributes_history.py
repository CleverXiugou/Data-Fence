"""Attribute history API and Fabric adapter checks without ledger writes."""

import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient


PROJECT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "fabric-network"))
HISTORY_PATH = "/api/v1/identity-attributes/history"
RECORD = {
    "userId": "USER_001", "operatorUserId": "manager_01",
    "attributeHashes": ["a" * 64], "updatedAt": "2026-11-18T06:00:00Z", "txId": "a" * 64,
}
REQUEST = {"userId": "OPERATOR_001", "didPrivateKey": "a" * 43, "targetUserId": "USER_001"}
CALLER_BINDING = {"userId": "OPERATOR_001", "did": "did:key:operator", "status": "ACTIVE"}


class IdentityAttributesHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = TemporaryDirectory(prefix="dacf-attributes-history-")
        cls.environment = patch.dict(os.environ, {
            "DACF_DATA_DIR": cls.directory.name,
        })
        cls.environment.start()
        from release.management_api import app, delegate
        from api.did_auth import DIDIdentity
        cls.client, cls.fabric = TestClient(app), delegate
        cls.resolve_patch = patch.object(app.state.client_identity, "resolve_identity",
                                         return_value=DIDIdentity("did:key:operator"))
        cls.resolve_patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        cls.resolve_patch.stop()
        cls.environment.stop()
        cls.directory.cleanup()

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.json()["code"], code)
        self.assertIsNone(response.json()["data"])
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_returns_all_registrations_with_operator_identity_and_without_writes(self):
        records = [deepcopy(RECORD), {**RECORD, "txId": "b" * 64},
                   {**RECORD, "txId": "c" * 64, "operatorUserId": "manager_02",
                    "updatedAt": "2026-11-18T06:01:00Z", "attributeHashes": ["b" * 64]}]
        records[0]["didPrivateKey"] = "must-not-leak"
        with (
            patch.object(self.fabric, "get_identity_attributes_history", AsyncMock(return_value=records)) as read,
            patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)) as binding,
            patch.object(self.fabric, "submit_identity_attributes", AsyncMock()) as write,
        ):
            response = self.client.post(HISTORY_PATH, json=REQUEST)
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertEqual(data["userId"], "USER_001")
        self.assertEqual([r["txId"] for r in data["records"]], ["a" * 64, "b" * 64, "c" * 64])
        self.assertEqual(data["records"][0]["attributeHashes"], data["records"][1]["attributeHashes"])
        self.assertEqual(data["records"][0]["targetUserId"], "USER_001")
        self.assertNotIn("didPrivateKey", response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        read.assert_awaited_once_with("USER_001")
        binding.assert_awaited_once_with("OPERATOR_001")
        write.assert_not_awaited()

    def test_no_history_is_an_empty_array(self):
        with patch.object(self.fabric, "get_identity_attributes_history", AsyncMock(return_value=[])), patch.object(
            self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)
        ):
            response = self.client.post(HISTORY_PATH, json=REQUEST)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"code": 0, "message": "success", "data": {"userId": "USER_001", "records": []}})

    def test_bad_requests_never_query_fabric(self):
        payloads = [{}, {**REQUEST, "userId": None}, {**REQUEST, "userId": 12}, {**REQUEST, "userId": True}, {**REQUEST, "userId": ""},
                    {**REQUEST, "userId": "USER-001"}, {**REQUEST, "userId": "a" * 129}, {**REQUEST, "userId": " OPERATOR_001"},
                    {**REQUEST, "targetUserId": "USER-001"}, {**REQUEST, "targetUserId": "a" * 129},
                    {key: value for key, value in REQUEST.items() if key != "didPrivateKey"},
                    {**REQUEST, "startTime": "2026-11-18"}]
        with patch.object(self.fabric, "get_identity_attributes_history", AsyncMock()) as read:
            for payload in payloads:
                with self.subTest(payload=payload):
                    self.assert_error(self.client.post(HISTORY_PATH, json=payload), 400, "INVALID_REQUEST")
            response = self.client.post(HISTORY_PATH, content='{"userId":"OPERATOR_001","didPrivateKey":"'+("a"*43)+'","targetUserId":"USER_001","targetUserId":"OTHER"}', headers={"Content-Type": "application/json"})
            self.assert_error(response, 400, "INVALID_REQUEST")
            read.assert_not_awaited()

    def test_fabric_errors_are_not_empty_history(self):
        from api.errors import FabricIdentityAttributeError
        for message in ("history database disabled", "peer not found", "history query timed out"):
            with self.subTest(message=message):
                with patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)), patch.object(
                    self.fabric, "get_identity_attributes_history", AsyncMock(side_effect=FabricIdentityAttributeError(message))
                ):
                    response = self.client.post(HISTORY_PATH, json=REQUEST)
                self.assert_error(response, 502, "FABRIC_IDENTITY_ATTRIBUTES_HISTORY_FAILED")

    def test_caller_requires_active_binding_and_matching_did(self):
        for binding, code, status in ((None, "FABRIC_IDENTITY_NOT_BOUND", 403),
                                      ({**CALLER_BINDING, "status": "INACTIVE"}, "FABRIC_IDENTITY_INACTIVE", 403),
                                      ({**CALLER_BINDING, "did": "did:key:other"}, "DID_BINDING_MISMATCH", 403)):
            with self.subTest(code=code), patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=binding)), patch.object(
                self.fabric, "get_identity_attributes_history", AsyncMock()
            ) as read:
                response = self.client.post(HISTORY_PATH, json=REQUEST)
                self.assert_error(response, status, code)
                read.assert_not_awaited()

    def test_bad_records_never_return_partial_history(self):
        invalid = [None, {}, {**RECORD, "userId": "OTHER"}, {**RECORD, "operatorUserId": None},
                   {**RECORD, "txId": "wrong"}, {**RECORD, "attributeHashes": []},
                   {**RECORD, "attributeHashes": ["a" * 64, "a" * 64]},
                   {**RECORD, "attributeHashes": ["b" * 64, "a" * 64]},
                   {**RECORD, "updatedAt": "invalid"}, {**RECORD, "updatedAt": "2026-11-18T06:00:00"}]
        for record in invalid:
            with self.subTest(record=record):
                with patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)), patch.object(
                    self.fabric, "get_identity_attributes_history", AsyncMock(return_value=[RECORD, record])
                ):
                    response = self.client.post(HISTORY_PATH, json=REQUEST)
                self.assert_error(response, 502, "INVALID_FABRIC_RESPONSE")
        for records in (None, {}, [RECORD, RECORD], [RECORD, {**RECORD, "txId": "b" * 64, "updatedAt": "2026-11-18T05:00:00Z"}]):
            with self.subTest(records=records):
                with patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)), patch.object(
                    self.fabric, "get_identity_attributes_history", AsyncMock(return_value=records)
                ):
                    response = self.client.post(HISTORY_PATH, json=REQUEST)
                self.assert_error(response, 502, "INVALID_FABRIC_RESPONSE")

    def test_openapi_documents_caller_credentials_and_keeps_authorization_external(self):
        schema = self.client.get("/openapi.json").json()
        operation = schema["paths"][HISTORY_PATH]["post"]
        self.assertTrue({"200", "400", "502"}.issubset(operation["responses"]))
        self.assertTrue({"401", "403", "400", "502"}.issubset(operation["responses"]))
        request = schema["components"]["schemas"]["IdentityAttributesHistoryRequestModel"]
        self.assertEqual(set(request["properties"]), {"userId", "didPrivateKey", "targetUserId"})


class FabricAttributesHistoryReadTests(unittest.IsolatedAsyncioTestCase):
    async def query(self, *, result=None, error=None):
        from api.fabric_service import FabricService
        service = FabricService()
        call = AsyncMock(return_value=result, side_effect=error)
        service._sdk = SimpleNamespace(chaincode_query=call)
        with patch.object(service, "_load_sdk"), patch.object(service, "_user", return_value=object()):
            value = await service.get_identity_attributes_history("USER_001")
        self.assertEqual(call.call_args.kwargs["fcn"], "GetIdentityAttributesHistory")
        self.assertEqual(call.call_args.kwargs["args"], ["USER_001"])
        return value

    async def test_decodes_complete_history_and_empty_array(self):
        self.assertEqual(await self.query(result=json.dumps([RECORD]).encode()), [RECORD])
        self.assertEqual(await self.query(result="[]"), [])

    async def test_query_failure_is_not_empty_history(self):
        from api.errors import FabricIdentityAttributeError
        for error in (RuntimeError("history database disabled"), RuntimeError("peer not found"), asyncio.TimeoutError()):
            with self.subTest(error=error):
                with self.assertRaises(FabricIdentityAttributeError):
                    await self.query(error=error)

    async def test_rejects_invalid_or_missing_history(self):
        from api.errors import FabricIdentityAttributeError
        for result in (None, b"\xff", "not json", "null", "{}"):
            with self.subTest(result=result):
                with self.assertRaises(FabricIdentityAttributeError):
                    await self.query(result=result)


if __name__ == "__main__":
    unittest.main()
