"""Validate and hash the public DACF decryption metadata stored on Fabric."""
from __future__ import annotations

import hashlib
import json
import re

from api.encryption import EncryptionError

HYBRID_FIELDS = frozenset({"key_ct", "key_ct_hash", "data_ct_addr", "data_ct_hash"})
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ADDRESS = re.compile(r"^db://sm4_ciphertexts/([1-9][0-9]{0,18})$")


def hybrid_cipher_hash(hybrid: dict) -> str:
    if not isinstance(hybrid, dict) or set(hybrid) != HYBRID_FIELDS:
        raise EncryptionError("incomplete DACF decryption metadata", 502)
    if not isinstance(hybrid["key_ct"], dict) or set(hybrid["key_ct"]) != {"policy_name", "C0", "C1", "C2", "C3", "C4"}:
        raise EncryptionError("invalid DACF key ciphertext metadata", 502)
    for name in ("key_ct_hash", "data_ct_hash"):
        if not isinstance(hybrid[name], str) or not _DIGEST.fullmatch(hybrid[name]):
            raise EncryptionError("invalid DACF ciphertext digest", 502)
    address = hybrid["data_ct_addr"]
    match = _ADDRESS.fullmatch(address) if isinstance(address, str) else None
    if not match or int(match.group(1)) > 9223372036854775807:
        raise EncryptionError("invalid DACF ciphertext address", 502)
    try:
        # Unicode attribute names are valid object keys here.
        encoded = json.dumps(hybrid, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise EncryptionError("DACF decryption metadata is not valid JSON", 502) from exc
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
