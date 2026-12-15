"""SQLite storage for the relay."""

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (address TEXT PRIMARY KEY, ik TEXT NOT NULL, handle TEXT, data TEXT NOT NULL, updated REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS records_handle ON records(handle) WHERE handle IS NOT NULL;
CREATE TABLE IF NOT EXISTS mailboxes (id TEXT PRIMARY KEY, auth_key TEXT NOT NULL, mode TEXT NOT NULL, cap_hash TEXT, pow_bits INTEGER, webhook TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS deposits (seq INTEGER PRIMARY KEY AUTOINCREMENT, mailbox TEXT NOT NULL, body BLOB NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS deposits_mailbox ON deposits(mailbox, seq);
CREATE TABLE IF NOT EXISTS nonces (scope TEXT NOT NULL, nonce TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(scope, nonce));
"""

RETENTION_SECONDS = 30 * 86400


class RelayStore:
    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.executescript(SCHEMA)

    def q(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._db.execute(sql, args))

    def x(self, sql: str, args: tuple[Any, ...] = ()) -> int:
        with self._lock:
            cur = self._db.execute(sql, args)
            return cur.lastrowid or cur.rowcount

    def use_nonce(self, scope: str, nonce: str) -> bool:
        with self._lock:
            try:
                self._db.execute("INSERT INTO nonces VALUES (?,?,?)", (scope, nonce, time.time()))
                return True
            except sqlite3.IntegrityError:
                return False

    def sweep(self) -> None:
        cutoff = time.time() - RETENTION_SECONDS
        self.x("DELETE FROM deposits WHERE at < ?", (cutoff,))
        self.x("DELETE FROM nonces WHERE at < ?", (time.time() - 900,))
