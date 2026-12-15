"""Identity (Ed25519) and key-agreement (X25519) keys, and domain-separated
signatures over canonical JSON."""

from __future__ import annotations

from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from vowra.util import b64d, b64e, canonical_json, sha256

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw
_RAW_PRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()


class SigningKey:
    """An Ed25519 key. `seed` is the 32-byte private key."""

    def __init__(self, seed: bytes | None = None) -> None:
        self._sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed) if seed else ed25519.Ed25519PrivateKey.generate()

    @property
    def seed(self) -> bytes:
        return self._sk.private_bytes(_RAW, _RAW_PRIV, _NOENC)

    @property
    def public(self) -> bytes:
        return self._sk.public_key().public_bytes(_RAW, _RAW_PUB)

    @property
    def public_b64(self) -> str:
        return b64e(self.public)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    def __repr__(self) -> str:
        return f"SigningKey(public={self.public_b64})"


class AgreementKey:
    """An X25519 key."""

    def __init__(self, raw: bytes | None = None) -> None:
        self._sk = x25519.X25519PrivateKey.from_private_bytes(raw) if raw else x25519.X25519PrivateKey.generate()

    @property
    def raw(self) -> bytes:
        return self._sk.private_bytes(_RAW, _RAW_PRIV, _NOENC)

    @property
    def private_key(self) -> x25519.X25519PrivateKey:
        return self._sk

    @property
    def public(self) -> bytes:
        return self._sk.public_key().public_bytes(_RAW, _RAW_PUB)

    @property
    def public_b64(self) -> str:
        return b64e(self.public)

    def dh(self, peer_public: bytes) -> bytes:
        return self._sk.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))

    def __repr__(self) -> str:
        return f"AgreementKey(public={self.public_b64})"


def verify(public: bytes, signature: bytes, data: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def _signing_bytes(domain: str, obj: dict[str, Any]) -> bytes:
    body = {k: v for k, v in obj.items() if k != "sig"}
    return domain.encode() + b"\n" + canonical_json(body).encode()


def sign_object(key: SigningKey, domain: str, obj: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of `obj` with `sig` added."""
    out = {k: v for k, v in obj.items() if k != "sig"}
    out["sig"] = b64e(key.sign(_signing_bytes(domain, out)))
    return out


def verify_object(public: bytes, domain: str, obj: dict[str, Any]) -> bool:
    sig = obj.get("sig")
    if not isinstance(sig, str):
        return False
    try:
        raw = b64d(sig)
    except ValueError:
        return False
    return verify(public, raw, _signing_bytes(domain, obj))


def fingerprint(ik: bytes) -> str:
    return b64e(sha256(ik)[:16])


def safety_code(ik_a: bytes, ik_b: bytes) -> str:
    lo, hi = sorted([ik_a, ik_b])
    h = sha256(lo + hi)
    return " ".join(f"{int.from_bytes(h[5 * i : 5 * i + 5], 'big') % 100000:05d}" for i in range(6))
