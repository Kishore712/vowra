"""Identifier and secret generation. All randomness comes from the OS CSPRNG."""

from __future__ import annotations

import secrets


def new_id(prefix: str) -> str:
    """An opaque 128-bit identifier such as `ixn_3f2a…`."""
    return f"{prefix}_{secrets.token_hex(16)}"


def new_pairwise_id() -> str:
    """A pairwise identifier: different for every relationship, so contacts cannot link a person."""
    return f"pid_{secrets.token_hex(16)}"


def new_secret_token(prefix: str) -> str:
    """A 256-bit bearer secret. Only its hash is ever stored."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"
