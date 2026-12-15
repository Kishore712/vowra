"""SQLite storage for a node. Every table carries account_id; queries in the
node core always scope by it."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Protocol

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, address TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS owner_keys (public_key TEXT PRIMARY KEY, account_id TEXT NOT NULL, label TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys (credential_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, account_id TEXT, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, agent_id TEXT, account_id TEXT NOT NULL, family TEXT, expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family);
CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_codes (code_hash TEXT PRIMARY KEY, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS invites (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS relationships (account_id TEXT NOT NULL, id TEXT NOT NULL, state TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(account_id, id));
CREATE TABLE IF NOT EXISTS items (seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, id TEXT NOT NULL, relationship_id TEXT NOT NULL,
  direction TEXT NOT NULL, type TEXT NOT NULL, state TEXT NOT NULL, created TEXT NOT NULL, data TEXT NOT NULL, UNIQUE(account_id, id));
CREATE INDEX IF NOT EXISTS items_rel ON items(account_id, relationship_id, direction, created);
CREATE TABLE IF NOT EXISTS idempotency (account_id TEXT NOT NULL, agent_id TEXT NOT NULL, key TEXT NOT NULL, item_id TEXT NOT NULL, created REAL NOT NULL, PRIMARY KEY(account_id, agent_id, key));
CREATE TABLE IF NOT EXISTS claims (account_id TEXT NOT NULL, item_id TEXT NOT NULL, agent_id TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(account_id, item_id));
CREATE TABLE IF NOT EXISTS conversations (account_id TEXT NOT NULL, relationship_id TEXT NOT NULL, id TEXT NOT NULL, agent_id TEXT, PRIMARY KEY(account_id, relationship_id, id));
CREATE TABLE IF NOT EXISTS feed (seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, item_id TEXT NOT NULL, event TEXT NOT NULL, agent_id TEXT, at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS feed_account ON feed(account_id, seq);
CREATE TABLE IF NOT EXISTS cursors (agent_id TEXT PRIMARY KEY, cursor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, state TEXT NOT NULL, item_id TEXT, relationship_id TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rules (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, at TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_account ON events(account_id, seq);
CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, relationship_id TEXT, mailbox TEXT NOT NULL,
  cap TEXT, pow_bits INTEGER, body BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL, item_id TEXT);
CREATE TABLE IF NOT EXISTS nonces (scope TEXT NOT NULL, nonce TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(scope, nonce));
"""


SEALED_PREFIX = "e1:"
DB_CONTEXT = "vowra/1 db"


class Cipher(Protocol):
    def seal(self, data: bytes, context: str) -> str: ...
    def unseal(self, sealed: str, context: str) -> bytes: ...


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self.lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.executescript(SCHEMA)
        self._depth = 0
        self._cipher: Cipher | None = None

    def use_cipher(self, cipher: Cipher) -> None:
        """Encrypt every JSON record written from now on (and read both forms).
        On a hosted node this keeps messages, contacts and the audit log
        unreadable to whoever can read the disk."""
        self._cipher = cipher

    def dumps(self, obj: Any) -> str:
        text = dumps(obj)
        if self._cipher is None:
            return text
        return SEALED_PREFIX + self._cipher.seal(text.encode(), DB_CONTEXT)

    def loads(self, s: str) -> Any:
        if s.startswith(SEALED_PREFIX):
            if self._cipher is None:
                raise RuntimeError("this database is encrypted; the node needs its master key")
            return json.loads(self._cipher.unseal(s[len(SEALED_PREFIX) :], DB_CONTEXT))
        return json.loads(s)

    @contextmanager
    def tx(self) -> Iterator[None]:
        with self.lock:
            if self._depth == 0:
                self._db.execute("BEGIN IMMEDIATE")
            else:
                self._db.execute(f"SAVEPOINT sp{self._depth}")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self._db.execute("ROLLBACK")
                else:
                    self._db.execute(f"ROLLBACK TO sp{self._depth}")
                    self._db.execute(f"RELEASE sp{self._depth}")
                raise
            self._depth -= 1
            if self._depth == 0:
                self._db.execute("COMMIT")
            else:
                self._db.execute(f"RELEASE sp{self._depth}")

    def q(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self.lock:
            return list(self._db.execute(sql, args))

    def one(self, sql: str, args: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args: tuple[Any, ...] = ()) -> int:
        with self.lock:
            cur = self._db.execute(sql, args)
            return int(cur.lastrowid or 0) if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def meta(self, key: str) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.x("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def use_nonce(self, scope: str, nonce: str, at: float) -> bool:
        with self.lock:
            try:
                self._db.execute("INSERT INTO nonces VALUES (?,?,?)", (scope, nonce, at))
                return True
            except sqlite3.IntegrityError:
                return False


def dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"))


def loads(s: str) -> Any:
    return json.loads(s)
