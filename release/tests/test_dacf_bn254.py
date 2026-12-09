"""Exercise BN254 key issuance and the serialized hybrid decryption path."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "crypto-module"))

from DACF import create_app


class BN254KeyIssuanceTests(unittest.TestCase):
    def post(self, client, action, payload, expected_status=200):
        response = client.post("/v1/algorithm/" + action, json=payload)
        self.assertEqual(response.status_code, expected_status, response.text)
        return response.json()

    def test_multi_authority_key_survives_restart_and_serialized_decryption(self):
        attributes = [
            f"FIELD{index}:VALUE@{('UT', 'OU')[index % 2]}" for index in range(100)
        ]
        issuance = {"gid": "USER_001", "attributes": attributes, "time": 1700000000}
        with TemporaryDirectory(prefix="dacf-bn254-") as directory:
            with TestClient(create_app(data_dir=directory)) as client:
                self.post(client, "genca", {"action": "init", "authorities": ["UT", "OU"]})
                self.post(client, "genca", {"action": "advance", "time": 1000})
                self.assertEqual(self.post(client, "instance", None)["curve"], "BN254")
                self.post(client, "global-setup", None)
                for authority in ("UT", "OU"):
                    self.post(client, "auth-setup", {"name": authority}, 201)
                user_key = self.post(client, "keygen", issuance, 201)["user_key"]
                self.assertEqual(len(user_key["sks"]), 100)
                self.assertEqual(len({item["KP"]["value"] for item in user_key["sks"].values()}), 100)
                self.assertEqual(set(user_key["attr_names"]), set(user_key["sks"]))

                # Two authorities and their full attribute values participate in decryption.
                encrypted = self.post(client, "hybrid-encrypt", {
                    "DO_id": "USER_001",
                    "policy_str": f"({attributes[0]} and {attributes[1]})",
                    "plaintext": "BN254 round trip",
                }, 201)["hybrid_ct"]
                hybrid = {name: encrypted[name] for name in (
                    "key_ct", "key_ct_hash", "data_ct_addr", "data_ct_hash",
                )}

            with TestClient(create_app(data_dir=directory)) as client:
                restored = self.post(client, "hybrid-decrypt", {"user_key": user_key, "hybrid_ct": hybrid})
                self.assertEqual(restored, {"type": "text", "plaintext": "BN254 round trip"})

                updated = self.post(client, "key-update", dict(issuance, time=1700000001))
                self.assertTrue(updated["updated"])
                self.assertEqual(updated["user_key"]["sks"]["FIELD0@UT"]["time"], 1700000001)
                restored = self.post(client, "hybrid-decrypt", {
                    "user_key": updated["user_key"], "hybrid_ct": hybrid,
                })
                self.assertEqual(restored["plaintext"], "BN254 round trip")

                revoked = self.post(client, "key-revoke", dict(issuance, attributes=attributes[1:]))
                self.assertTrue(revoked["updated"])
                self.post(client, "hybrid-decrypt", {
                    "user_key": revoked["user_key"], "hybrid_ct": hybrid,
                }, 403)
