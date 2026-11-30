"""Request-scoped DID credentials. No DID private key is persisted by this service."""
import asyncio
from contextlib import asynccontextmanager
import fcntl
import hashlib
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .config import Settings
from .did_auth import DIDValidationError, encode_did_private_key, identity_from_private_key
from .errors import BindingError
from .interfaces.identity_binding.service import IdentityBindingService


class ClientIdentity:
    def __init__(self, binding_service):
        self.binding_service = binding_service

    @classmethod
    def for_service(cls, binding_service):
        return cls(binding_service)

    @classmethod
    def for_fabric(cls, fabric):
        return cls.for_service(IdentityBindingService(fabric))

    @asynccontextmanager
    async def registration_lock(self, user_id):
        def acquire():
            directory = Settings.from_env().wallet_dir.parent / "identity-registration-locks"
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = directory / (hashlib.sha256(user_id.encode()).hexdigest() + ".lock")
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except BaseException:
                os.close(fd)
                raise
            return fd
        task = asyncio.create_task(asyncio.to_thread(acquire))
        try:
            fd = await asyncio.shield(task)
        except asyncio.CancelledError:
            task.add_done_callback(lambda result: os.close(result.result()) if not result.exception() else None)
            raise
        try:
            yield
        finally:
            os.close(fd)

    async def register(self, payload):
        self.binding_service.validate_user_id(payload.userId)
        async with self.registration_lock(payload.userId):
            private_key = encode_did_private_key(Ed25519PrivateKey.generate())
            identity = self.resolve_identity(private_key)
            result = await self.binding_service.bind_identity(payload.userId, identity.did)
            return {**result, "didPrivateKey": private_key}

    @staticmethod
    def resolve_identity(private_key):
        try:
            return identity_from_private_key(private_key)
        except DIDValidationError as exc:
            raise BindingError("DID_PRIVATE_KEY_INVALID", str(exc), 401) from None
