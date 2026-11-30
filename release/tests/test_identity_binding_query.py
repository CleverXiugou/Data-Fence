"""Exercise binding queries through the unified gateway and Fabric adapter."""

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from fastapi.testclient import TestClient


PROJECT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "fabric-network"))

QUERY_PATH = "/api/v1/identity-bindings/query"
CALLER = {"userId": "OPERATOR_001", "did": "did:key:operator", "status": "ACTIVE"}
BINDING = {
    "userId": "USER_001",
    "did": "did:key:zExample",
    "identityId": "x509::example-user::example-ca",
    "status": "ACTIVE",
    "boundAt": "2026-11-18T06:00:00Z",
}


class IdentityBindingQueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = TemporaryDirectory(prefix="dacf-binding-query-")
        cls.environment = patch.dict(os.environ, {
            "DACF_DATA_DIR": cls.directory.name,
        })
        cls.environment.start()
        from release.management_api import app, delegate
        from api.did_auth import DIDIdentity
        cls.app, cls.fabric = app, delegate
        # No lifespan: the query requires neither crypto initialization nor writes.
        cls.client = TestClient(app)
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

    def test_reads_current_binding_without_credentials_or_writes(self):
        for status in ("ACTIVE", "INACTIVE"):
            with self.subTest(status=status):
                expected = {**BINDING, "status": status}
                stored = {**expected, "didPrivateKey": "must-not-leak", "private_sk": "must-not-leak"}
                with (
                    patch.object(self.fabric, "get_identity_binding", AsyncMock(side_effect=[CALLER, stored])) as read,
                    patch.object(self.fabric, "submit_bind", AsyncMock()) as write,
                    patch.object(self.fabric, "register_user", Mock()) as register,
                    patch.object(self.fabric, "save_wallet", Mock()) as save,
                ):
                    response = self.client.post(QUERY_PATH, json={"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001"})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json(), {"code": 0, "message": "success", "data": expected})
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(read.await_args_list[0].args, ("OPERATOR_001",))
                self.assertEqual(read.await_args_list[1].args, ("USER_001",))
                write.assert_not_awaited()
                register.assert_not_called()
                save.assert_not_called()

    def test_missing_binding_returns_404(self):
        with patch.object(self.fabric, "get_identity_binding", AsyncMock(side_effect=[CALLER, None])):
            response = self.client.post(QUERY_PATH, json={"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001"})
        self.assert_error(response, 404, "IDENTITY_BINDING_NOT_FOUND")

    def test_invalid_requests_do_not_query_fabric(self):
        payloads = [{}, {"userId": None}, {"userId": 123}, {"userId": True},
                    {"userId": ""}, {"userId": "a" * 129}, {"userId": "USER-001"},
                    {"userId": " USER_001"}, {"userId": "用户"},
                    {"userId": "OPERATOR_001", "didPrivateKey": "a"*43},
                    {"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001", "extra": True}]
        with patch.object(self.fabric, "get_identity_binding", AsyncMock()) as read:
            for payload in payloads:
                with self.subTest(payload=payload):
                    self.assert_error(self.client.post(QUERY_PATH, json=payload), 400, "INVALID_REQUEST")
            read.assert_not_awaited()

    def test_query_failure_is_not_reported_as_unbound(self):
        from api.errors import FabricBindError
        with patch.object(self.fabric, "get_identity_binding", AsyncMock(side_effect=[CALLER, FabricBindError("peer not found")])):
            response = self.client.post(QUERY_PATH, json={"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001"})
        self.assert_error(response, 502, "FABRIC_IDENTITY_BINDING_QUERY_FAILED")

    def test_invalid_ledger_records_return_502(self):
        records = [{}, [], {**BINDING, "identityId": ""}, {**BINDING, "boundAt": None},
                   {**BINDING, "userId": "OTHER"}, {**BINDING, "status": "UNKNOWN"}]
        for record in records:
            with self.subTest(record=record):
                with patch.object(self.fabric, "get_identity_binding", AsyncMock(side_effect=[CALLER, record])):
                    response = self.client.post(QUERY_PATH, json={"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001"})
                self.assert_error(response, 502, "INVALID_FABRIC_RESPONSE")

    def test_openapi_includes_query_and_health_still_responds(self):
        schema = self.client.get("/openapi.json").json()
        operation = schema["paths"][QUERY_PATH]["post"]
        self.assertTrue({"200", "400", "404", "502"}.issubset(operation["responses"]))
        self.assertTrue({"401", "403"}.issubset(operation["responses"]))
        self.assertTrue({"409", "422"}.isdisjoint(operation["responses"]))
        request = schema["components"]["schemas"]["IdentityBindingQueryRequestModel"]
        self.assertEqual(set(request["properties"]), {"userId", "didPrivateKey", "targetUserId"})
        self.assertNotIn("/health", schema["paths"])
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_caller_must_be_active_and_did_must_match(self):
        for caller, status, code in (
            (None, 403, "FABRIC_IDENTITY_NOT_BOUND"),
            ({**CALLER, "status": "INACTIVE"}, 403, "FABRIC_IDENTITY_INACTIVE"),
            ({**CALLER, "did": "did:key:other"}, 403, "DID_BINDING_MISMATCH"),
        ):
            with self.subTest(code=code), patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=caller)) as read:
                response = self.client.post(QUERY_PATH, json={"userId": "OPERATOR_001", "didPrivateKey": "a"*43, "targetUserId": "USER_001"})
                self.assert_error(response, status, code)
                read.assert_awaited_once_with("OPERATOR_001")


class FabricBindingReadTests(unittest.IsolatedAsyncioTestCase):
    async def query(self, *, result=None, error=None):
        from api.fabric_service import FabricService
        service = FabricService()
        service._sdk = SimpleNamespace(chaincode_query=AsyncMock(return_value=result, side_effect=error))
        with patch.object(service, "_load_sdk"), patch.object(service, "_user", return_value=object()):
            return await service.get_identity_binding("USER_001")

    async def test_only_explicit_missing_binding_returns_none(self):
        result = await self.query(error=RuntimeError("identity binding not found for userId USER_001"))
        self.assertIsNone(result)

    async def test_infrastructure_not_found_errors_remain_failures(self):
        from api.errors import FabricBindError
        for message in ("peer not found", "channel not found", "chaincode not found"):
            with self.subTest(message=message):
                with self.assertRaises(FabricBindError):
                    await self.query(error=RuntimeError(message))

    async def test_malformed_responses_remain_failures(self):
        from api.errors import FabricBindError
        for result in (None, b"null", b"\xff", "[]", "not json"):
            with self.subTest(result=result):
                with self.assertRaises(FabricBindError):
                    await self.query(result=result)

    async def test_decodes_chaincode_json(self):
        import json
        self.assertEqual(await self.query(result=json.dumps(BINDING).encode()), BINDING)


if __name__ == "__main__":
    unittest.main()
