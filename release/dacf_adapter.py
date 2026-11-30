"""In-process bridge to the DACF algorithm and its persistent service state."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import io
import os
import sqlite3
import sys
import threading
import tempfile
from dataclasses import dataclass
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

from api.encryption import EncryptionError, EncryptionOptions, ProtectedUploadResult
from api.errors import DataAccessError
from .ciphertext_metadata import hybrid_cipher_hash


@dataclass(frozen=True)
class DecryptedFile:
    filename: str
    content: bytes



class _NamedBytesIO(io.BytesIO):
    def __init__(self, value: bytes, name: str):
        super().__init__(value)
        self.name = name


class DacfEncryptionProvider:
    """Use the senior's DACF implementation without starting its HTTP server."""

    def __init__(self, module_dir: Path, data_dir: Path):
        self.module_dir = module_dir
        self.data_dir = data_dir
        self._module: Any = None
        self._service: Any = None
        self._load_lock = threading.Lock()
        self._max_bytes = int(os.getenv("DACF_MAX_BYTES", str(10 * 1024 * 1024)))
        if self._max_bytes <= 0:
            raise ValueError("DACF_MAX_BYTES must be positive")

    def _load_service(self):
        if self._service is not None:
            return self._service
        with self._load_lock:
            if self._service is not None:
                return self._service
            module_dir = str(self.module_dir.resolve())
            if module_dir not in sys.path:
                sys.path.insert(0, module_dir)
            try:
                module = importlib.import_module("DACF")
                service = module._ApiService(
                    self.data_dir,
                    self._max_bytes,
                    [],
                )
                service.open()
            except Exception as exc:
                raise EncryptionError(f"failed to open DACF state: {exc}", 503) from exc
            self._module = module
            self._service = service
            return service

    @property
    def max_bytes(self) -> int:
        return self._service.max_bytes if self._service is not None else self._max_bytes

    def encrypt_and_store(
        self, plaintext: bytes, *, file_name: str | None, options: EncryptionOptions
    ) -> ProtectedUploadResult:
        policy = options.values.get("policy_str")
        do_id = options.values.get("do_id")
        if not isinstance(policy, str) or not policy.strip():
            raise EncryptionError("policy_str is required", 400)
        if not isinstance(do_id, str) or not do_id.strip():
            raise EncryptionError("do_id is required", 400)
        if file_name is not None and (
            not file_name or file_name in (".", "..")
            or any(char in file_name for char in "/\\:")
            or any(ord(char) < 32 for char in file_name)
        ):
            raise EncryptionError("file name must be a safe single name", 400)

        service = self._load_service()
        if len(plaintext) > service.max_bytes:
            raise EncryptionError("file exceeds DACF_MAX_BYTES", 413)
        module = self._module
        source = _NamedBytesIO(plaintext, file_name) if file_name is not None else plaintext
        with service.lock:
            public_keys = {name: keys[0] for name, keys in service.authorities.items()}
            if not public_keys:
                raise EncryptionError(
                    f"no DACF authority is initialized in {self.data_dir}; provision keys before uploading",
                    503,
                )
            try:
                with redirect_stdout(StringIO()):
                    hybrid_ct = module.HybridEncrypt(
                        service.group, service.scheme, service.gp, public_keys,
                        do_id, source, policy, db_path=service.database_path,
                    )
            except (module.DACFValidationError, TypeError, ValueError) as exc:
                raise EncryptionError(f"DACF rejected the policy or input: {exc}", 422) from exc
            except Exception as exc:
                raise EncryptionError(f"DACF encryption failed: {exc}") from exc

            data_ct = hybrid_ct.get("data_ct") or {}
            data_id = data_ct.get("data_id")
            if not isinstance(data_id, str) or not data_id:
                raise EncryptionError("DACF returned an incomplete ciphertext", 502)
            try:
                hybrid = module._api_value({name: hybrid_ct[name] for name in
                    ("key_ct", "key_ct_hash", "data_ct_addr", "data_ct_hash")}, service.group)
            except (KeyError, TypeError, ValueError) as exc:
                raise EncryptionError("DACF returned invalid decryption metadata", 502) from exc
            ciphertext_id = uuid4().hex
            cipher_hash = hybrid_cipher_hash(hybrid)

        plain_hash = hashlib.new("sm3", plaintext).hexdigest()
        return ProtectedUploadResult(
            storage_url=f"api://ciphertexts/{ciphertext_id}",
            plain_hash=f"sm3:{plain_hash}",
            cipher_hash=cipher_hash,
            metadata={"hybrid_ct": hybrid},
        )

    def validate_user_key(self, user_key, *, user_id, passport_hash):
        if not isinstance(user_key, dict) or user_key.get("gid") != user_id:
            raise DataAccessError("USER_KEY_IDENTITY_MISMATCH", "attribute key does not belong to userId", 403)
        names = user_key.get("attr_names")
        if not isinstance(names, list) or not names or not isinstance(names[0], str):
            raise DataAccessError("USER_KEY_INVALID", "attribute key is invalid")
        service, module = self._load_service(), self._module
        with service.lock:
            gp = module._api_value(service.gp, service.group)
            name = names[0]
            ct = {"policy_name": name, "C0": gp["egg"]}
            for field, source in (("C1", "egg"), ("C2", "g1"), ("C3", "g1"), ("C4", "g2")):
                ct[field] = {name: gp[source]}
            dummy = {"key_ct": ct, "key_ct_hash": "0"*64,
                     "data_ct_addr": "db://sm4_ciphertexts/1", "data_ct_hash": "0"*64}
            try:
                decoded, _ = module._decode_decryption_request(service, {"user_key": user_key, "hybrid_ct": dummy})
                if not service.verify_user_key(decoded): raise ValueError()
            except (module._HttpError, ValueError, TypeError, KeyError) as exc:
                raise DataAccessError("USER_KEY_INVALID", "attribute key integrity validation failed") from exc
        digest = hashlib.sha256(user_key["access_pass"].encode("utf-8")).hexdigest()
        if not hmac.compare_digest(digest, passport_hash.lower()):
            raise DataAccessError("PASSPORT_KEY_MISMATCH", "passportHash does not match the supplied attribute key", 403)

    def decrypt_file(self, *, user_key, record):
        hybrid_ct = record.get("hybridCt")
        if hybrid_ct is None:
            raise DataAccessError("CIPHERTEXT_METADATA_MISSING", "Fabric file record has no hybridCt", 409)

        expected_hash = record.get("cipherHash")
        try:
            actual_hash = hybrid_cipher_hash(hybrid_ct)
        except EncryptionError as exc:
            raise DataAccessError("CIPHERTEXT_INTEGRITY_FAILED", "on-chain ciphertext metadata is invalid", 409) from exc
        if (
            not isinstance(expected_hash, str)
            or not expected_hash.isascii()
            or not hmac.compare_digest(actual_hash, expected_hash)
        ):
            raise DataAccessError("CIPHERTEXT_INTEGRITY_FAILED", "on-chain ciphertext metadata differs from its Fabric commitment", 409)

        service, module = self._load_service(), self._module
        with service.lock:
            try:
                module._resolve_data_address(service, hybrid_ct["data_ct_addr"])
            except module._HttpError as exc:
                raise DataAccessError("CIPHERTEXT_NOT_FOUND", "file ciphertext not found", 404) from exc
            except (OSError, sqlite3.Error) as exc:
                raise DataAccessError("CIPHERTEXT_STORAGE_UNAVAILABLE", "file ciphertext storage is unavailable", 503) from exc

            try:
                key, hybrid = module._decode_decryption_request(service, {
                    "user_key": user_key, "hybrid_ct": hybrid_ct})
                with tempfile.TemporaryDirectory(prefix="dacf-response-") as temporary:
                    with redirect_stdout(StringIO()):
                        restored = module.HybridDecrypt(service.group, service.scheme, service.gp,
                            key, hybrid, db_path=service.database_path, output_dir=Path(temporary))
                    if not isinstance(restored, Path):
                        raise DataAccessError("INVALID_CIPHERTEXT_PACKAGE", "stored ciphertext is not a file", 409)
                    if restored.stat().st_size > service.max_bytes:
                        raise DataAccessError("FILE_TOO_LARGE", "recovered file exceeds the configured size", 413)
                    content, filename = restored.read_bytes(), restored.name
                expected = record.get("plainHash")
                actual = "sm3:" + hashlib.new("sm3", content).hexdigest()
                if not isinstance(expected, str) or not hmac.compare_digest(actual, expected):
                    raise DataAccessError("PLAINTEXT_INTEGRITY_FAILED", "recovered file differs from its ledger digest", 409)
                return DecryptedFile(filename, content)
            except SQLAlchemyError as exc:
                raise DataAccessError("CIPHERTEXT_STORAGE_UNAVAILABLE", "file ciphertext storage is unavailable", 503) from exc
            except module.DACFAccessDenied as exc:
                raise DataAccessError("DECRYPTION_DENIED", "attributes do not satisfy the file policy", 403) from exc
            except module.DACFIntegrityError as exc:
                raise DataAccessError("CIPHERTEXT_INTEGRITY_FAILED", "ciphertext integrity validation failed", 409) from exc
            except module._HttpError as exc:
                raise DataAccessError("INVALID_CIPHERTEXT_PACKAGE", "stored ciphertext is invalid", 409) from exc
            except (TypeError, ValueError, KeyError) as exc:
                if str(exc) == "SM4 ciphertext authentication failed.":
                    raise DataAccessError("DECRYPTION_DENIED", "attribute key cannot decrypt this file", 403) from exc
                raise DataAccessError("INVALID_CIPHERTEXT_PACKAGE", "stored ciphertext is invalid", 409) from exc

    def close(self) -> None:
        with self._load_lock:
            if self._service is not None:
                self._service.close()
                self._service = None
