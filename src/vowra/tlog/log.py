"""Transparency Log: an append-only Merkle log of salted
commitments. Entries reveal nothing, yet anyone holding a record and its salt
can prove it was logged. v0.1 runs in-process over the Interaction Store; the
proof and checkpoint formats match a tile-based log, so storage can move to
Tessera without changing receipts."""

from __future__ import annotations

from vowra.crypto.keys import Ed25519KeyPair
from vowra.store.db import Db
from vowra.tlog.checkpoint import Checkpoint, checkpoint_body, sign_checkpoint
from vowra.tlog.merkle import consistency_proof, inclusion_proof, leaf_hash, root_of
from vowra.util.canonical import b64


class TransparencyLog:
    def __init__(self, db: Db, key: Ed25519KeyPair, origin: str = "vowra.local/log") -> None:
        self.db = db
        self._key = key
        self.origin = origin
        self._cache: list[bytes] = []

    @property
    def public_key_hex(self) -> str:
        return self._key.public_key_hex

    def append(self, commitment_hex: str) -> int:
        """Appends a commitment and returns its leaf index. Joins the caller's transaction."""
        size = self.size()
        self.db.execute(
            "INSERT INTO log_leaves (idx, leaf_hash, commitment) VALUES (?, ?, ?)",
            (size, leaf_hash(bytes.fromhex(commitment_hex)), commitment_hex),
        )
        return size

    def size(self) -> int:
        row = self.db.fetchone("SELECT COUNT(*) AS n FROM log_leaves")
        return int(row["n"]) if row else 0

    def _leaves(self, size: int | None = None) -> list[bytes]:
        n = self.size()
        if len(self._cache) != n:
            # A rolled-back transaction can shrink the table, so always re-read on mismatch.
            self._cache = [bytes(r["leaf_hash"]) for r in self.db.fetchall("SELECT leaf_hash FROM log_leaves ORDER BY idx")]
        return self._cache if size is None else self._cache[:size]

    def leaf_hash_at(self, index: int) -> bytes:
        leaves = self._leaves()
        if not 0 <= index < len(leaves):
            raise IndexError("no such leaf")
        return leaves[index]

    def root(self, size: int | None = None) -> bytes:
        return root_of(self._leaves(size))

    def checkpoint(self) -> Checkpoint:
        size = self.size()
        return sign_checkpoint(self.origin, size, self.root(size), self._key)

    def checkpoint_body_for(self, size: int) -> str:
        return checkpoint_body(self.origin, size, b64(self.root(size)))

    def inclusion(self, index: int, size: int | None = None) -> list[str]:
        n = self.size() if size is None else size
        return [b64(p) for p in inclusion_proof(self._leaves(n), index)]

    def consistency(self, old_size: int, new_size: int | None = None) -> list[str]:
        n = self.size() if new_size is None else new_size
        return [b64(p) for p in consistency_proof(self._leaves(n), old_size)]
