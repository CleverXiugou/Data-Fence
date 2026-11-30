import base64
import binascii
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

BASE58BTC_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DID_PREFIX = "did:key:"
ED25519_MULTICODEC = b"\xed\x01"


class DIDValidationError(ValueError):
    pass


@dataclass(frozen=True)
class DIDIdentity:
    """Public identity derived by the server from the request's private key."""
    did: str


def _base58btc_encode(value: bytes) -> str:
    number = int.from_bytes(value, "big")
    encoded = ""

    while number:
        number, remainder = divmod(number, 58)
        encoded = BASE58BTC_ALPHABET[remainder] + encoded

    leading_zeroes = len(value) - len(value.lstrip(b"\x00"))
    return "1" * leading_zeroes + (encoded or "1")


def did_from_public_key(public_key: bytes) -> str:
    """Create an Ed25519 did:key from a 32-byte raw public key."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise DIDValidationError("Ed25519 public key must contain exactly 32 bytes")
    return DID_PREFIX + "z" + _base58btc_encode(ED25519_MULTICODEC + public_key)


def encode_did_private_key(key: Ed25519PrivateKey) -> str:
    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def identity_from_private_key(encoded: str) -> DIDIdentity:
    if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", encoded):
        raise DIDValidationError("didPrivateKey must be unpadded Base64URL of a 32-byte Ed25519 private key")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=")
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != encoded:
            raise ValueError()
        key = Ed25519PrivateKey.from_private_bytes(raw)
    except (ValueError, binascii.Error) as exc:
        raise DIDValidationError("didPrivateKey is invalid") from exc
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return DIDIdentity(did_from_public_key(public))
