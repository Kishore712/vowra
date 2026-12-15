"""The per-direction hash ratchet and envelopes (spec §6)."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from vowra.util import hmac_sha256

ENVELOPE_PREFIX = b"\x02"
BUCKETS = (1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10)
MAX_SKIP = 1000


def pad(data: bytes) -> bytes:
    for size in BUCKETS:
        if len(data) + 1 <= size:
            return data + b"\x80" + b"\x00" * (size - len(data) - 1)
    raise ValueError("item too large to send")


def unpad(data: bytes) -> bytes:
    i = data.rstrip(b"\x00")
    if not i.endswith(b"\x80"):
        raise ValueError("bad padding")
    return i[:-1]


def step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Return (message_key, next_chain_key)."""
    return hmac_sha256(chain_key, b"\x01"), hmac_sha256(chain_key, b"\x02")


def _aad(mailbox_id: str, n: int) -> bytes:
    return mailbox_id.encode() + n.to_bytes(8, "big")


def _nonce(n: int) -> bytes:
    return b"\x00" * 4 + n.to_bytes(8, "big")


def seal(mailbox_id: str, n: int, message_key: bytes, plaintext: bytes) -> bytes:
    ct = ChaCha20Poly1305(message_key).encrypt(_nonce(n), pad(plaintext), _aad(mailbox_id, n))
    return ENVELOPE_PREFIX + n.to_bytes(8, "big") + ct


def counter_of(body: bytes) -> int:
    if len(body) < 9 or not body.startswith(ENVELOPE_PREFIX):
        raise ValueError("not a channel envelope")
    return int.from_bytes(body[1:9], "big")


def open_sealed(mailbox_id: str, message_key: bytes, body: bytes) -> bytes:
    n = counter_of(body)
    return unpad(ChaCha20Poly1305(message_key).decrypt(_nonce(n), body[9:], _aad(mailbox_id, n)))


class ReceiveChain:
    """Receiving side state: next expected counter, current chain key, and a
    bounded set of skipped message keys for out-of-order envelopes."""

    def __init__(self, chain_key: bytes, next_n: int = 0, skipped: dict[int, bytes] | None = None) -> None:
        self.chain_key = chain_key
        self.next_n = next_n
        self.skipped = dict(skipped or {})

    def key_for(self, n: int) -> bytes:
        if n < self.next_n:
            if n in self.skipped:
                return self.skipped.pop(n)
            raise ValueError("replayed or expired counter")
        if n - self.next_n > MAX_SKIP:
            raise ValueError("counter too far ahead")
        while self.next_n < n:
            mk, self.chain_key = step(self.chain_key)
            self.skipped[self.next_n] = mk
            self.next_n += 1
        mk, self.chain_key = step(self.chain_key)
        self.next_n += 1
        while len(self.skipped) > MAX_SKIP:
            self.skipped.pop(min(self.skipped))
        return mk
