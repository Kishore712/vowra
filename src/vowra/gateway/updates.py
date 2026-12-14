"""Delivery queue for results and state changes. Written inside
the same transaction as the event it reports, so an update exists if and only
if the event committed. Readers keep a cursor."""

from __future__ import annotations

import json
from typing import Any

from vowra.store.db import Db


class UpdateFeed:
    def __init__(self, db: Db) -> None:
        self.db = db

    def push(self, owner_id: str, update: dict[str, Any]) -> None:
        self.db.execute("INSERT INTO updates (owner_id, data) VALUES (?, ?)", (owner_id, json.dumps(update, separators=(",", ":"))))

    def list(self, owner_id: str, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT seq, data FROM updates WHERE owner_id = ? AND seq > ? ORDER BY seq LIMIT ?", (owner_id, after, max(1, min(limit, 500)))
        )
        return [{**json.loads(r["data"]), "seq": int(r["seq"])} for r in rows]
