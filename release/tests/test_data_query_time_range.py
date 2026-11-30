"""Exercise DACF-10 time filtering through the unified API."""

from copy import deepcopy
from datetime import datetime
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from fastapi.testclient import TestClient


PROJECT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "fabric-network"))
QUERY_PATH = "/api/v1/data/query"
PAYLOAD = {"userId": "READER_001", "dataId": "data-example", "didPrivateKey": "a" * 43}
BINDING = {"userId": "READER_001", "did": "did:key:test", "status": "ACTIVE"}
FILE = {"dataId": "data-example", "uploaderUserId": "OWNER_001",
        "timestamp": "2026-01-01T00:00:00Z", "hybridCt": {"key_ct": {"policy_name": "ROLE@UT"}}}


def access(tx_id, timestamp, result="SUCCESS"):
    return {"userId": "READER_001", "dataId": "data-example", "timestamp": timestamp,
            "fabricIdentity": "x509::reader", "result": result,
            "errorCode": "DECRYPTION_DENIED" if result == "FAILED" else "", "txId": tx_id}


# Deliberately unordered. The file's upload time is outside the tested range.
ACCESSES = [access("end", "2026-11-18T06:01:00Z"),
            access("start", "2026-11-18T06:00:00Z"),
            access("before", "2026-11-18T05:59:59Z"),
            access("middle", "2026-11-18T06:00:30Z", "FAILED")]
RANGE = {"startTime": "2026-11-18 14:00:00", "endTime": "2026-11-18 14:01:00"}


class DataQueryTimeRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = TemporaryDirectory(prefix="dacf-data-query-")
        cls.environment = patch.dict(os.environ, {
            "DACF_DATA_DIR": cls.directory.name,
        })
        cls.environment.start()
        from release.management_api import app, delegate
        cls.app, cls.fabric = app, delegate
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        cls.environment.stop()
        cls.directory.cleanup()

    def setUp(self):
        from api.did_auth import DIDIdentity
        self.result = {"data": deepcopy(FILE), "accesses": deepcopy(ACCESSES)}
        self.read = AsyncMock(return_value=self.result)
        self.binding = AsyncMock(return_value=deepcopy(BINDING))
        self.write = AsyncMock()
        for patcher in (
            patch.object(self.app.state.client_identity, "resolve_identity", return_value=DIDIdentity("did:key:test")),
            patch.object(self.fabric, "get_identity_binding", self.binding),
            patch.object(self.fabric, "identity_available", Mock(return_value=True)),
            patch.object(self.fabric, "query_data_with_accesses", self.read),
            patch.object(self.fabric, "record_data_access_result", self.write),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def query(self, **fields):
        return self.client.post(QUERY_PATH, json={**PAYLOAD, **fields})

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.json()["code"], code)
        self.assertIsNone(response.json()["data"])

    def test_beijing_range_includes_start_excludes_end_and_preserves_response(self):
        response = self.query(**RANGE)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"code": 0, "message": "success", "data": {
            "data": FILE, "accesses": [ACCESSES[3], ACCESSES[1]],
        }})
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.read.assert_awaited_once_with(user_id="READER_001", data_id="data-example")
        self.write.assert_not_awaited()
        self.assertEqual(self.result["accesses"], ACCESSES)

    def test_absent_null_and_empty_ranges_return_all_records_newest_first(self):
        cases = [{}, {"startTime": None}, {"endTime": ""}]
        cases.extend({"startTime": start, "endTime": end}
                     for start in (None, "") for end in (None, ""))
        for fields in cases:
            with self.subTest(fields=fields):
                response = self.query(**fields)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["data"], {
                    "data": FILE, "accesses": [ACCESSES[i] for i in (0, 3, 1, 2)],
                })

    def test_empty_matches_and_no_accesses_keep_file_information(self):
        response = self.query(startTime="2027-01-01 00:00:00", endTime="2027-01-02 00:00:00")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"], {"data": FILE, "accesses": []})
        self.result["accesses"] = []
        for fields in ({}, RANGE):
            response = self.query(**fields)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["data"], {"data": FILE, "accesses": []})

    def test_utc_records_work_with_python_310_datetime_parser(self):
        def legacy_fromisoformat(value):
            if value.endswith("Z"):
                raise ValueError("Invalid isoformat string: " + repr(value))
            return datetime.fromisoformat(value)

        with patch("api.interfaces.data_query.service.datetime", wraps=datetime) as parser:
            parser.fromisoformat.side_effect = legacy_fromisoformat
            for fields, expected in (({}, [ACCESSES[i] for i in (0, 3, 1, 2)]),
                                     (RANGE, [ACCESSES[3], ACCESSES[1]])):
                with self.subTest(fields=fields):
                    response = self.query(**fields)
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertEqual(response.json()["data"]["accesses"], expected)
        self.assertEqual(self.result["accesses"], ACCESSES)

    def test_cross_day_conversion_fractional_seconds_and_offset_ordering(self):
        records = [access("end", "2026-11-18T16:00:00Z"),
                   access("inside", "2026-11-18T15:59:59.999999Z"),
                   access("start", "2026-11-18T00:00:00+08:00"),
                   access("before", "2026-11-17T15:59:59Z")]
        self.result["accesses"] = records
        response = self.query(startTime="2026-11-18 00:00:00", endTime="2026-11-19 00:00:00")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["data"]["accesses"], [records[1], records[2]])

    def test_single_sided_equal_and_reversed_ranges_fail_before_fabric_query(self):
        invalid = [{"startTime": RANGE["startTime"]}, {"endTime": RANGE["endTime"]},
                   {"startTime": "", "endTime": RANGE["endTime"]},
                   {"startTime": RANGE["startTime"], "endTime": None},
                   {"startTime": RANGE["startTime"], "endTime": RANGE["startTime"]},
                   {"startTime": RANGE["endTime"], "endTime": RANGE["startTime"]}]
        for fields in invalid:
            with self.subTest(fields=fields):
                self.assert_error(self.query(**fields), 400, "INVALID_REQUEST")
        self.binding.assert_not_awaited()
        self.read.assert_not_awaited()

    def test_bad_types_formats_and_impossible_dates_are_rejected(self):
        invalid = [123, True, [], {}, "2026-11-18", "2026-11-18T14:00:00",
                   "2026-11-18T14:00:00Z", "2026-11-18 14:00:00+08:00",
                   "2026-11-18 14:00:00.1", "2026-1-18 14:00:00", "2026-02-29 14:00:00",
                   "2026-11-31 14:00:00", "2026-11-18 24:00:00", "0000-01-01 00:00:00"]
        for field in ("startTime", "endTime"):
            for value in invalid:
                with self.subTest(field=field, value=value):
                    self.assert_error(self.query(**{**RANGE, field: value}), 400, "INVALID_REQUEST")
        self.read.assert_not_awaited()

    def test_identity_and_private_key_requirements_are_preserved(self):
        for binding, code in ((None, "FABRIC_IDENTITY_NOT_BOUND"),
                              ({**BINDING, "status": "INACTIVE"}, "FABRIC_IDENTITY_INACTIVE"),
                              ({**BINDING, "did": "did:key:other"}, "DID_BINDING_MISMATCH")):
            self.binding.return_value = binding
            self.assert_error(self.query(**RANGE), 403, code)
        missing_key = {key: value for key, value in PAYLOAD.items() if key != "didPrivateKey"}
        self.assert_error(self.client.post(QUERY_PATH, json=missing_key), 400, "INVALID_REQUEST")
        self.read.assert_not_awaited()

    def test_malformed_access_time_returns_502_without_partial_history(self):
        for malformed in (None, {}, {"timestamp": None}, {"timestamp": 123},
                          {"timestamp": "invalid"}, {"timestamp": "2026-11-18T06:00:00"}):
            self.result["accesses"] = [ACCESSES[1], malformed]
            for fields in ({}, RANGE):
                with self.subTest(record=malformed, fields=fields):
                    self.assert_error(self.query(**fields), 502, "INVALID_FABRIC_RESPONSE")

    def test_fabric_failure_is_not_an_empty_result(self):
        from api.errors import FabricDataQueryError
        self.read.side_effect = FabricDataQueryError("peer unavailable")
        self.assert_error(self.query(**RANGE), 502, "FABRIC_DATA_QUERY_FAILED")

    def test_openapi_only_adds_optional_request_fields(self):
        schema = self.client.get("/openapi.json").json()
        request = schema["components"]["schemas"]["DataQueryRequestModel"]
        self.assertEqual(set(request["properties"]), set(PAYLOAD) | {"startTime", "endTime"})
        self.assertEqual(set(request["required"]), set(PAYLOAD))
        response = schema["components"]["schemas"]["DataQueryData"]
        self.assertEqual(set(response["properties"]), {"data", "accesses"})


if __name__ == "__main__":
    unittest.main()
