"""Encodings, ids and time used everywhere. Everything signed or hashed goes
through canonical_json."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any


def now() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    """RFC 3339, UTC, milliseconds, Z."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)


def iso_in(**delta: float) -> str:
    return iso(now() + timedelta(**delta))


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def new_secret(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def _normalise(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise TypeError("canonical_json: non-finite numbers are not allowed")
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
    return json.dumps(_normalise(value), separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def cbytes(value: Any) -> bytes:
    return canonical_json(value).encode()


def sha256(data: bytes | str) -> bytes:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("expected a base64url string")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_json_object(raw: bytes | str, limit: int = 1 << 20) -> dict[str, Any]:
    if len(raw) > limit:
        raise ValueError("body too large")

    def _reject(c: str) -> Any:
        raise ValueError("non-finite numbers are not allowed")

    obj = json.loads(raw, parse_constant=_reject)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj
