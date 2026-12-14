"""Deterministic encodings used for everything Vowra signs or hashes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from datetime import datetime
from typing import Any

from vowra.util.clock import iso


def _normalise(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise TypeError("canonical_json: non-finite numbers are not allowed")
        # One encoding per number: 2.0 and 2 are the same value.
        return int(value) if value.is_integer() else value
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, (list, tuple)):
        return [_normalise(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key in sorted(value):
            if not isinstance(key, str):
                raise TypeError("canonical_json: object keys must be strings")
            out[key] = _normalise(value[key])
        return out
    raise TypeError(f"canonical_json: unsupported type {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Sorted keys, no whitespace, one encoding per number. Two components that
    build the same object always produce the same bytes."""
    return json.dumps(_normalise(value), separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256(data: str | bytes) -> bytes:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).digest()


def sha256_hex(data: str | bytes) -> str:
    return sha256(data).hex()


def hmac_sha256(key: str | bytes, data: str | bytes) -> bytes:
    k = key.encode() if isinstance(key, str) else key
    d = data.encode() if isinstance(data, str) else data
    return hmac.new(k, d, hashlib.sha256).digest()


def digest_of(value: Any) -> str:
    return sha256_hex(canonical_json(value))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def from_b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def from_b64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)
