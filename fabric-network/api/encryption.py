"""Encryption and protected-storage pipeline used by the data upload flow."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol


class EncryptionError(Exception):
    """Raised when protected processing or ciphertext storage fails."""

    def __init__(self, message: str, status_code: int = 500):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class EncryptionOptions:
    values: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class ProtectedUploadResult:
    storage_url: str
    plain_hash: str
    cipher_hash: str
    metadata: Mapping[str, Any]


class EncryptionProvider(Protocol):
    def encrypt_and_store(
        self,
        plaintext: bytes,
        *,
        file_name: str | None,
        options: EncryptionOptions,
    ) -> ProtectedUploadResult:
        ...
