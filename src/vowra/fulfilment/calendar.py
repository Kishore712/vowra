"""A stand-in for an external calendar provider (Google, Microsoft…). It plays
both roles the design needs: a read-only free/busy source for the Disclosure
Engine and a write API with idempotency keys for the Effect Executor. Tests
inject failures to exercise reconciliation (S6)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Protocol, TypedDict

from vowra.store.db import Db
from vowra.util.clock import iso, parse_time
from vowra.util.ids import new_id


class Interval(TypedDict):
    start: str
    end: str


FailureMode = Literal["none", "fail_before_write", "timeout_after_write", "unreachable"]


class ProviderError(Exception):
    """The provider could not be reached or did not answer."""


class FreeBusySource(Protocol):
    def is_connected(self, owner_id: str) -> bool: ...
    def busy(self, owner_id: str, start: datetime, end: datetime) -> list[Interval]: ...


class CalendarWriter(Protocol):
    def create_event(self, owner_id: str, idempotency_key: str, event: dict[str, Any]) -> str: ...
    def find_by_idempotency_key(self, owner_id: str, idempotency_key: str) -> str | None: ...


class CalendarProvider:
    def __init__(self, db: Db) -> None:
        self.db = db
        self._failure: FailureMode = "none"

    def _doc(self, owner_id: str) -> dict[str, Any] | None:
        return self.db.get("calendar", owner_id)

    def connect(self, owner_id: str, busy: list[Interval] | None = None) -> None:
        existing = self._doc(owner_id)
        self.db.put(
            "calendar",
            owner_id,
            {"owner_id": owner_id, "busy": normalise_intervals(busy or []), "events": existing["events"] if existing else []},
        )

    def set_busy(self, owner_id: str, busy: list[Interval]) -> None:
        d = self._doc(owner_id)
        if d is None:
            raise ValueError("calendar not connected")
        d["busy"] = normalise_intervals(busy)
        self.db.put("calendar", owner_id, d)

    def is_connected(self, owner_id: str) -> bool:
        return self._doc(owner_id) is not None

    def busy(self, owner_id: str, start: datetime, end: datetime) -> list[Interval]:
        d = self._doc(owner_id)
        if d is None:
            return []
        intervals: list[Interval] = [*d["busy"], *(Interval(start=e["start"], end=e["end"]) for e in d["events"])]
        return [i for i in intervals if parse_time(i["end"]) > start and parse_time(i["start"]) < end]

    def events(self, owner_id: str) -> list[dict[str, Any]]:
        d = self._doc(owner_id)
        return list(d["events"]) if d else []

    def inject_failure(self, mode: FailureMode) -> None:
        self._failure = mode

    def create_event(self, owner_id: str, idempotency_key: str, event: dict[str, Any]) -> str:
        mode = self._failure
        if mode in ("unreachable", "fail_before_write"):
            if mode == "fail_before_write":
                self._failure = "none"
            raise ProviderError("calendar provider unavailable")
        d = self._doc(owner_id)
        if d is None:
            raise ProviderError("calendar not connected")
        existing = next((e for e in d["events"] if e["idempotency_key"] == idempotency_key), None)
        if existing is None:
            existing = {**event, "external_id": new_id("evt"), "idempotency_key": idempotency_key}
            d["events"].append(existing)
            self.db.put("calendar", owner_id, d)
        if mode == "timeout_after_write":
            self._failure = "none"
            raise ProviderError("timeout waiting for calendar provider")
        return str(existing["external_id"])

    def find_by_idempotency_key(self, owner_id: str, idempotency_key: str) -> str | None:
        if self._failure == "unreachable":
            raise ProviderError("calendar provider unavailable")
        d = self._doc(owner_id)
        found = next((e for e in (d["events"] if d else []) if e["idempotency_key"] == idempotency_key), None)
        return None if found is None else str(found["external_id"])


def normalise_intervals(busy: list[Interval]) -> list[Interval]:
    """Validates and canonicalises intervals. Raises ValueError."""
    out: list[Interval] = []
    for b in busy:
        start, end = parse_time(b["start"]), parse_time(b["end"])
        if end <= start:
            raise ValueError("busy interval must end after it starts")
        out.append({"start": iso(start), "end": iso(end)})
    return out
