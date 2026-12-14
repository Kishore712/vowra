"""Ed25519 keys: owner root keys (the v0.1 stand-in for a passkey), SDK
agent keys and service signing keys. The 32-byte seed is the format Biscuit
uses too, so an owner's root key also signs mandate tokens."""

from __future__ import annotations

import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vowra.util.canonical import b64url, from_b64url


class Ed25519KeyPair:
    __slots__ = ("_private", "_seed", "public_key_hex")

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self._seed = bytes(seed)
        self._private = Ed25519PrivateKey.from_private_bytes(self._seed)
        self.public_key_hex: str = self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    @classmethod
    def generate(cls) -> Ed25519KeyPair:
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> Ed25519KeyPair:
        return cls(bytes.fromhex(seed_hex))

    def seed_hex(self) -> str:
        return self._seed.hex()

    def seed_bytes(self) -> bytes:
        return self._seed

    def sign(self, message: str | bytes) -> str:
        data = message.encode() if isinstance(message, str) else message
        return b64url(self._private.sign(data))

    def __repr__(self) -> str:  # never print the seed
        return f"Ed25519KeyPair(public={self.public_key_hex[:16]}…)"


def verify_ed25519(public_key_hex: str, message: str | bytes, signature_b64url: str) -> bool:
    """Never raises: any malformed input is simply a failed verification."""
    try:
        raw = bytes.fromhex(public_key_hex)
        if len(raw) != 32:
            return False
        key = Ed25519PublicKey.from_public_bytes(raw)
        key.verify(from_b64url(signature_b64url), message.encode() if isinstance(message, str) else message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
