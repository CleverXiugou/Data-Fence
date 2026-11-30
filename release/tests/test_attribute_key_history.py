"""Audit query, issuance metadata, and Fabric protocol regression checks."""
import asyncio
from copy import deepcopy
import hashlib
import json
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
PATH = "/api/v1/attribute-keys/history"
RECORD = {"operation": "ISSUE", "version": 1, "passportHash": "a" * 64,
          "attributeHashes": ["b" * 64], "attributeRegistrationTxId": "c" * 64,
          "issuedAt": "2026-11-18T06:00:00Z", "txId": "d" * 64, "isCurrent": True}
DATA = {"userId": "USER_001", "records": [RECORD]}
REQUEST = {"userId": "OPERATOR_001", "didPrivateKey": "a" * 43, "targetUserId": "USER_001"}
CALLER_BINDING = {"userId": "OPERATOR_001", "did": "did:key:operator", "status": "ACTIVE"}


class AttributeKeyHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = TemporaryDirectory(prefix="dacf-key-history-")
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

    def query(self, data):
        with patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)), patch.object(
            self.fabric, "get_attribute_key_history", AsyncMock(return_value=data)
        ) as read:
            response = self.client.post(PATH, json=REQUEST)
        read.assert_awaited_once_with("USER_001")
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response

    def test_all_operations_with_operator_identity_without_private_information_or_writes(self):
        records = [{**RECORD, "operation": operation, "version": i + 1,
                    "txId": char * 64, "isCurrent": i == 2, "user_key": {"secret": "must-not-leak"}}
                   for i, (operation, char) in enumerate(zip(("ISSUE", "UPDATE", "REVOKE"), "def"))]
        with patch.object(self.fabric, "submit_passport", AsyncMock()) as write:
            response = self.query({"userId": "USER_001", "records": records})
        self.assertEqual(response.status_code, 200, response.text)
        output = response.json()["data"]["records"]
        self.assertEqual([r["operation"] for r in output], ["ISSUE", "UPDATE", "REVOKE"])
        self.assertEqual([r["isCurrent"] for r in output], [False, False, True])
        self.assertEqual(set(output[0]), set(RECORD))
        self.assertNotIn("must-not-leak", response.text)
        write.assert_not_awaited()

    def test_empty_history_is_success(self):
        expected = {"userId": "USER_001", "records": []}
        response = self.query(expected)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"code": 0, "message": "success", "data": expected})

    def test_bad_requests_never_query_fabric(self):
        with patch.object(self.fabric, "get_attribute_key_history", AsyncMock()) as read:
            for payload in ({}, {**REQUEST, "userId": 12}, {**REQUEST, "userId": "bad-id"}, {**REQUEST, "userId": "a" * 129},
                            {**REQUEST, "userId": ""}, {**REQUEST, "targetUserId": "bad-id"},
                            {key: value for key, value in REQUEST.items() if key != "didPrivateKey"}):
                with self.subTest(payload=payload):
                    response = self.client.post(PATH, json=payload)
                    self.assertEqual(response.status_code, 400, response.text)
            read.assert_not_awaited()

    def test_malformed_or_incomplete_history_returns_no_partial_result(self):
        invalid_records = [{**RECORD, **change} for change in (
            {"operation": "OTHER"}, {"version": True}, {"version": 2}, {"isCurrent": False},
            {"isCurrent": 1}, {"passportHash": "bad"}, {"attributeRegistrationTxId": "bad"},
            {"txId": "bad"}, {"attributeHashes": []}, {"attributeHashes": ["b" * 64] * 2},
            {"attributeHashes": ["c" * 64, "b" * 64]}, {"issuedAt": "not-time"},
            {"issuedAt": "2026-11-18T06:00:00"})]
        invalid = [None, [], {}, {**DATA, "userId": "OTHER"}]
        invalid.extend({"userId": "USER_001", "records": [record]} for record in invalid_records)
        invalid.append({"userId": "USER_001", "records": [
            {**RECORD, "isCurrent": False}, {**RECORD, "version": 2}]})
        for data in invalid:
            with self.subTest(data=data):
                response = self.query(data)
                self.assertEqual(response.status_code, 502, response.text)
                self.assertEqual(response.json()["code"], "INVALID_FABRIC_RESPONSE")
                self.assertIsNone(response.json()["data"])

    def test_unavailable_history_is_not_empty_success(self):
        from api.errors import FabricPassportError
        with patch.object(self.fabric, "get_attribute_key_history", AsyncMock(side_effect=FabricPassportError("unavailable"))):
            with patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=CALLER_BINDING)):
                response = self.client.post(PATH, json=REQUEST)
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["code"], "FABRIC_ATTRIBUTE_KEY_HISTORY_FAILED")
        self.assertIsNone(response.json()["data"])

    def test_openapi_documents_caller_credentials(self):
        schema = self.client.get("/openapi.json").json()
        operation = schema["paths"][PATH]["post"]
        self.assertEqual(set(operation["responses"]), {"200", "400", "401", "403", "502"})
        request = schema["components"]["schemas"]["AttributeKeyHistoryRequest"]
        self.assertEqual(set(request["properties"]), {"userId", "didPrivateKey", "targetUserId"})
        self.assertNotIn("/health", schema["paths"])

    def test_caller_requires_active_binding_and_matching_did(self):
        for binding, code in ((None, "FABRIC_IDENTITY_NOT_BOUND"),
                              ({**CALLER_BINDING, "status": "INACTIVE"}, "FABRIC_IDENTITY_INACTIVE"),
                              ({**CALLER_BINDING, "did": "did:key:other"}, "DID_BINDING_MISMATCH")):
            with self.subTest(code=code), patch.object(self.fabric, "get_identity_binding", AsyncMock(return_value=binding)), patch.object(
                self.fabric, "get_attribute_key_history", AsyncMock()
            ) as read:
                response = self.client.post(PATH, json=REQUEST)
                self.assertEqual(response.status_code, 403, response.text)
                self.assertEqual(response.json()["code"], code)
                read.assert_not_awaited()


class IssuanceAuditTests(unittest.IsolatedAsyncioTestCase):
    def fixture(self, operation="ISSUE"):
        from release.key_issuance import KeyIssuanceService, KeyIssuanceRequest
        attributes = ["ROLE:STUDENT@UT"]
        hashes = [hashlib.sha256(attributes[0].encode()).hexdigest()]
        registered = {"userId": "USER_001", "attributeHashes": hashes, "txId": "c" * 64}
        fabric = SimpleNamespace(
            get_identity_binding=AsyncMock(return_value={"did": "did:test", "status": "ACTIVE"}),
            get_identity_attributes=AsyncMock(return_value=registered), identity_available=Mock(return_value=True),
            submit_passport=AsyncMock())
        managed = SimpleNamespace(resolve_identity=Mock(return_value=SimpleNamespace(did="did:test")))
        key = {"gid": "USER_001", "access_pass": "123456"}
        issuer = SimpleNamespace(issue=AsyncMock(return_value=key))
        service = KeyIssuanceService(fabric, managed, issuer, clock=lambda: 1794981600)
        request = KeyIssuanceRequest(userId="USER_001", didPrivateKey="a" * 43,
                                     operation=operation, attributes=attributes)
        return service, request, fabric, issuer, registered, hashes, key

    async def test_every_operation_links_exact_snapshot_and_preserves_public_response(self):
        for operation in ("ISSUE", "UPDATE", "REVOKE"):
            with self.subTest(operation=operation):
                service, request, fabric, issuer, registered, hashes, key = self.fixture(operation)
                async def issue(*args):
                    registered["txId"] = "e" * 64
                    registered["attributeHashes"] = ["f" * 64]
                    return key
                issuer.issue.side_effect = issue
                status, body = await service.issue(request)
                digest = hashlib.sha256(key["access_pass"].encode()).hexdigest()
                fabric.submit_passport.assert_awaited_once_with("USER_001", digest, operation=operation,
                    attribute_hashes=hashes, attribute_registration_tx_id="c" * 64)
                self.assertEqual(status, 200)
                self.assertEqual(body["data"], {"user_key": key,
                    "passport": {"passportHash": digest, "status": "REGISTERED"}})

    async def test_bad_registration_transaction_fails_before_generating_key(self):
        from api.errors import PassportError
        service, request, fabric, issuer, registered, _, _ = self.fixture()
        registered["txId"] = None
        with self.assertRaises(PassportError) as caught:
            await service.issue(request)
        self.assertEqual((caught.exception.code, caught.exception.status_code), ("INVALID_FABRIC_RESPONSE", 502))
        issuer.issue.assert_not_awaited()
        fabric.submit_passport.assert_not_awaited()

    async def test_changed_attributes_and_failed_commit_do_not_return_key(self):
        from api.errors import PassportError, FabricOperationError, FabricPassportError
        for error, code, status in ((FabricOperationError("ATTRIBUTE_REGISTRATION_CHANGED", "changed"),
                                    "ATTRIBUTE_REGISTRATION_CHANGED", 409),
                                   (FabricPassportError("commit failed"), "PASSPORT_REGISTRATION_FAILED", 502)):
            service, request, fabric, *_ = self.fixture()
            fabric.submit_passport.side_effect = error
            with self.assertRaises(PassportError) as caught:
                await service.issue(request)
            self.assertEqual((caught.exception.code, caught.exception.status_code), (code, status))


class FabricAuditProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def call(self, method, result=None, error=None):
        from api.fabric_service import FabricService
        service = FabricService()
        mock = AsyncMock(return_value=result, side_effect=error)
        service._sdk = SimpleNamespace(chaincode_query=mock, chaincode_invoke=mock)
        with patch.object(service, "_load_sdk"), patch.object(service, "_user", return_value=object()):
            if method == "history":
                value = await service.get_attribute_key_history("USER_001")
            else:
                value = await service.submit_passport("USER_001", "a" * 64, operation="ISSUE",
                    attribute_hashes=["b" * 64], attribute_registration_tx_id="c" * 64)
        args = mock.call_args.kwargs
        self.assertEqual(args["fcn"], "GetAttributeKeyHistory" if method == "history" else "RegisterPassport")
        expected = ["USER_001"] if method == "history" else ["a" * 64, "USER_001", "ISSUE", json.dumps(["b" * 64], separators=(",", ":")), "c" * 64]
        self.assertEqual(args["args"], expected)
        return value

    async def test_query_decodes_history_and_empty_object(self):
        for data in (DATA, {"userId": "USER_001", "records": []}):
            self.assertEqual(await self.call("history", json.dumps(data).encode()), data)

    async def test_query_rejects_unavailable_or_unparseable_response(self):
        from api.errors import FabricPassportError
        for result in (None, "[]", "null", "bad json", bytes([255])):
            with self.assertRaises(FabricPassportError):
                await self.call("history", result=result)
        with self.assertRaises(FabricPassportError):
            await self.call("history", error=asyncio.TimeoutError())

    async def test_submit_verifies_committed_audit_metadata(self):
        from api.errors import FabricPassportError
        committed = {**RECORD, "userId": "USER_001", "status": "ACTIVE"}
        self.assertEqual(await self.call("submit", json.dumps(committed).encode()), committed)
        for change in ({"operation": "UPDATE"}, {"attributeRegistrationTxId": "e" * 64},
                       {"attributeHashes": ["e" * 64]}, {"passportHash": "e" * 64},
                       {"userId": "OTHER"}, {"txId": None}, {"version": True}):
            with self.subTest(change=change), self.assertRaises(FabricPassportError):
                await self.call("submit", {**committed, **change})
        for value in (None, "bad json", "[]"):
            with self.assertRaises(FabricPassportError):
                await self.call("submit", value)

    async def test_chain_attribute_change_marker_survives_adapter(self):
        from api.errors import FabricOperationError
        with self.assertRaises(FabricOperationError) as caught:
            await self.call("submit", error=RuntimeError("ATTRIBUTE_REGISTRATION_CHANGED: changed"))
        self.assertEqual(caught.exception.code, "ATTRIBUTE_REGISTRATION_CHANGED")


if __name__ == "__main__":
    unittest.main()
