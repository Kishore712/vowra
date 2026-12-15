"""Proof of work for deposits into intro mailboxes (spec §4.2)."""

from __future__ import annotations

import secrets
from datetime import timedelta

from vowra.util import now, sha256


def _prefix(mailbox_id: str, day: str) -> bytes:
    return f"vowra/1 pow\n{mailbox_id}\n{day}".encode()


def _leading_zero_bits(h: bytes) -> int:
    bits = 0
    for byte in h:
        if byte == 0:
            bits += 8
            continue
        return bits + (8 - byte.bit_length())
    return bits


def solve(mailbox_id: str, bits: int) -> str:
    day = now().strftime("%Y-%m-%d")
    prefix = _prefix(mailbox_id, day)
    while True:
        nonce = secrets.token_hex(8)
        if _leading_zero_bits(sha256(prefix + nonce.encode())) >= bits:
            return nonce


def check(mailbox_id: str, bits: int, nonce: str) -> bool:
    if not nonce or len(nonce) > 64:
        return False
    today = now()
    days = (today, today - timedelta(days=1))
    return any(_leading_zero_bits(sha256(_prefix(mailbox_id, d.strftime("%Y-%m-%d")) + nonce.encode())) >= bits for d in days)
