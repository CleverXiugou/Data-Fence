"""Attribute sets above the former 100-item application cap remain supported."""

import hashlib
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

PROJECT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "fabric-network"))


class UnboundedAttributeSetTests(unittest.IsolatedAsyncioTestCase):
    async def test_identity_attribute_registration_accepts_101_attributes(self):
        from api.did_auth import DIDIdentity
        from api.interfaces.identity_attributes.schemas import IdentityAttributesRequestModel
        from api.interfaces.identity_attributes.service import (
            IdentityAttributesRequest,
            IdentityAttributesService,
        )

        attributes = [f"FIELD{index}:VALUE@UT" for index in range(101)]
        model = IdentityAttributesRequestModel.model_validate({
            "userId": "OPERATOR_001",
            "didPrivateKey": "a" * 43,
            "targetUserId": "USER_001",
            "attributes": attributes,
        })
        fabric = SimpleNamespace(
            get_identity_binding=AsyncMock(return_value={
                "userId": "OPERATOR_001", "did": "did:key:operator", "status": "ACTIVE",
            }),
            submit_identity_attributes=AsyncMock(side_effect=lambda **kwargs: {
                "operatorUserId": kwargs["operator_user_id"],
                "attributeHashes": kwargs["attribute_hashes"],
                "updatedAt": "2026-11-26T00:00:00Z",
                "txId": "a" * 64,
            }),
        )
        service = IdentityAttributesService(fabric)
        result = await service.register(IdentityAttributesRequest(
            user_id=model.userId,
            did_identity=DIDIdentity("did:key:operator"),
            target_user_id=model.targetUserId,
            attributes=model.attributes,
        ))

        self.assertEqual(len(result["attributeHashes"]), 101)
        fabric.submit_identity_attributes.assert_awaited_once()
        hashes = fabric.submit_identity_attributes.await_args.kwargs["attribute_hashes"]
        self.assertEqual(hashes, sorted(hashlib.sha256(item.encode()).hexdigest() for item in attributes))

    async def test_key_issuance_and_history_models_accept_101_attributes(self):
        from release.key_issuance import KeyIssuanceRequest
        from release.key_history import AttributeKeyHistoryRecord

        attributes = [f"ATTRIBUTE_{index}" for index in range(101)]
        request = KeyIssuanceRequest(
            userId="USER_001", operation="ISSUE", attributes=attributes, didPrivateKey="a" * 43,
        )
        self.assertEqual(len(request.attributes), 101)

        hashes = [f"{index + 1:064x}" for index in range(101)]
        record = AttributeKeyHistoryRecord(
            operation="ISSUE", version=1, passportHash="a" * 64,
            attributeHashes=hashes, attributeRegistrationTxId="b" * 64,
            issuedAt="2026-11-26T00:00:00Z", txId="c" * 64, isCurrent=True,
        )
        self.assertEqual(len(record.attributeHashes), 101)
