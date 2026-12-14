"""Request signatures for owners and SDK agents."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Final

from vowra.crypto.keys import Ed25519KeyPair
from vowra.util.canonical import sha256_hex
from vowra.util.clock import iso, now_utc

SIGNATURE_WINDOW: Final = timedelta(minutes=5)
HEADER_OWNER: Final = "x-vowra-owner"
HEADER_TIMESTAMP: Final = "x-vowra-timestamp"
HEADER_NONCE: Final = "x-vowra-nonce"
HEADER_SIGNATURE: Final = "x-vowra-signature"


def signing_message(method: str, path_and_query: str, timestamp: str, nonce: str, body: bytes | str) -> str:
    """The exact text a request signature covers."""
    raw = body.encode() if isinstance(body, str) else body
    return f"vowra-req-v1\n{method.upper()}\n{path_and_query}\n{timestamp}\n{nonce}\n{sha256_hex(raw)}"


def registration_message(display_name: str, public_key_hex: str) -> str:
    """What a new owner signs to prove possession of the key being registered."""
    return f"vowra-register-v1\n{public_key_hex}\n{display_name}"


def sign_request(key: Ed25519KeyPair, method: str, path_and_query: str, body: bytes | str, now: datetime | None = None) -> dict[str, str]:
    timestamp = iso(now or now_utc())
    nonce = secrets.token_hex(16)
    return {
        HEADER_TIMESTAMP: timestamp,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: key.sign(signing_message(method, path_and_query, timestamp, nonce, body)),
    }
