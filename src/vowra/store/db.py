"""The Interaction Store: one SQLite database with serialized
write transactions. The commit point t* of every effect is one `tx()` call, so
a recheck, the exposure charge, the release record and the update all happen
or none do."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any, TypeVar

from vowra.util.clock import iso

T = TypeVar("T")

MIGRATIONS = (
    """CREATE TABLE IF NOT EXISTS docs (
         kind TEXT NOT NULL, id TEXT NOT NULL,
         k1 TEXT, k2 TEXT, k3 TEXT,
         data TEXT NOT NULL, created_seq INTEGER NOT NULL,
         PRIMARY KEY (kind, id))""",
    "CREATE INDEX IF NOT EXISTS docs_k1 ON docs (kind, k1)",
    "CREATE INDEX IF NOT EXISTS docs_k2 ON docs (kind, k2)",
    "CREATE INDEX IF NOT EXISTS docs_k3 ON docs (kind, k3)",
    "CREATE TABLE IF NOT EXISTS log_leaves (idx INTEGER PRIMARY KEY, leaf_hash BLOB NOT NULL, commitment TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS updates (seq INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL, data TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS updates_owner ON updates (owner_id, seq)",
    """CREATE TABLE IF NOT EXISTS exposure_atoms (
         owner_id TEXT NOT NULL, counterparty_id TEXT NOT NULL, data_class TEXT NOT NULL,
         epoch TEXT NOT NULL, atom TEXT NOT NULL,
         PRIMARY KEY (owner_id, counterparty_id, data_class, epoch, atom))""",
    """CREATE TABLE IF NOT EXISTS exposure_bits (
         owner_id TEXT NOT NULL, counterparty_id TEXT NOT NULL, data_class TEXT NOT NULL,
         epoch TEXT NOT NULL, bits REAL NOT NULL,
         PRIMARY KEY (owner_id, counterparty_id, data_class, epoch))""",
    """CREATE TABLE IF NOT EXISTS seen_nonces (
         scope TEXT NOT NULL, nonce TEXT NOT NULL, seen_at TEXT NOT NULL, PRIMARY KEY (scope, nonce))""",
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
)


class Db:
    """A small document store over SQLite. Every document has a kind, an id,
    up to three indexed keys and a JSON body. All access is serialized by one
    re-entrant lock, so the store is safe to share between threads."""

    def __init__(self, path: str = ":memory:") -> None:
        self.sql = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.sql.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._depth = 0
        if path != ":memory:":
            self.sql.execute("PRAGMA journal_mode = WAL")
        self.sql.execute("PRAGMA busy_timeout = 5000")
        for m in MIGRATIONS:
            self.sql.execute(m)
        row = self.sql.execute("SELECT MAX(created_seq) AS s FROM docs").fetchone()
        self._seq: int = row["s"] or 0

    # -- transactions --------------------------------------------------------

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Atomic block. Nested blocks join the outer one through savepoints."""
        with self._lock:
            outer = self._depth == 0
            sp = f"sp{self._depth}"
            self.sql.execute("BEGIN IMMEDIATE" if outer else f"SAVEPOINT {sp}")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if outer:
                    self.sql.execute("ROLLBACK")
                else:
                    self.sql.execute(f"ROLLBACK TO {sp}")
                    self.sql.execute(f"RELEASE {sp}")
                raise
            else:
                self._depth -= 1
                self.sql.execute("COMMIT" if outer else f"RELEASE {sp}")

    def tx(self, fn: Callable[[], T]) -> T:
        with self.transaction():
            result = fn()
            if hasattr(result, "__await__"):
                raise TypeError("Db.tx callbacks must be synchronous")
        return result

    @property
    def in_transaction(self) -> bool:
        return self._depth > 0

    # -- documents -------------------------------------------------------------

    def put(self, kind: str, id: str, data: Any, k1: str | None = None, k2: str | None = None, k3: str | None = None) -> None:
        body = json.dumps(_plain(data), separators=(",", ":"))
        with self._lock:
            existing = self.sql.execute("SELECT created_seq FROM docs WHERE kind = ? AND id = ?", (kind, id)).fetchone()
            if existing:
                seq = existing["created_seq"]
            else:
                self._seq += 1
                seq = self._seq
            self.sql.execute(
                """INSERT INTO docs (kind, id, k1, k2, k3, data, created_seq) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (kind, id) DO UPDATE SET k1 = excluded.k1, k2 = excluded.k2, k3 = excluded.k3, data = excluded.data""",
                (kind, id, k1, k2, k3, body, seq),
            )

    def insert_once(self, kind: str, id: str, data: Any, k1: str | None = None, k2: str | None = None, k3: str | None = None) -> bool:
        with self._lock:
            cur = self.sql.execute(
                "INSERT OR IGNORE INTO docs (kind, id, k1, k2, k3, data, created_seq) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (kind, id, k1, k2, k3, json.dumps(_plain(data)), self._seq + 1),
            )
            if cur.rowcount > 0:
                self._seq += 1
            return cur.rowcount > 0

    def get(self, kind: str, id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.sql.execute("SELECT data FROM docs WHERE kind = ? AND id = ?", (kind, id)).fetchone()
        return None if row is None else dict(json.loads(row["data"]))

    def find(self, kind: str, k1: str | None = None, k2: str | None = None, k3: str | None = None) -> list[dict[str, Any]]:
        clauses, args = ["kind = ?"], [kind]
        for name, value in (("k1", k1), ("k2", k2), ("k3", k3)):
            if value is not None:
                clauses.append(f"{name} = ?")
                args.append(value)
        query = f"SELECT data FROM docs WHERE {' AND '.join(clauses)} ORDER BY created_seq"  # noqa: S608 (fixed column names)
        with self._lock:
            rows = self.sql.execute(query, args).fetchall()
        return [dict(json.loads(r["data"])) for r in rows]

    def delete(self, kind: str, id: str) -> None:
        with self._lock:
            self.sql.execute("DELETE FROM docs WHERE kind = ? AND id = ?", (kind, id))

    # -- raw SQL for the log, ledger and update feed ------------------------------

    def execute(self, query: str, args: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.sql.execute(query, args)

    def fetchone(self, query: str, args: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            row: sqlite3.Row | None = self.sql.execute(query, args).fetchone()
            return row

    def fetchall(self, query: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self.sql.execute(query, args).fetchall())

    # -- meta and nonces -------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        row = self.fetchone("SELECT value FROM meta WHERE key = ?", (key,))
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        self.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", (key, value))

    def use_nonce(self, scope: str, nonce: str, at: datetime) -> bool:
        """Records a nonce; False if it was already used in this scope (a replay)."""
        cur = self.execute("INSERT OR IGNORE INTO seen_nonces (scope, nonce, seen_at) VALUES (?, ?, ?)", (scope, nonce, iso(at)))
        return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self.sql.close()


def _plain(data: Any) -> Any:
    to_dict = getattr(data, "to_dict", None)
    return to_dict() if callable(to_dict) else data
