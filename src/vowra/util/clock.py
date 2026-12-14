"""Time. Everything takes a Clock so tests can move time by hand."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Protocol

HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


class Clock(Protocol):
    def now(self) -> datetime: ...


def now_utc() -> datetime:
    return datetime.now(UTC)


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class ManualClock:
    """A clock tests move by hand. Starts on a Monday morning."""

    def __init__(self, start: datetime | str = "2027-03-01T09:00:00+00:00") -> None:
        self._now = parse_time(start) if isinstance(start, str) else start

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now = self._now + delta

    def set(self, at: datetime | str) -> None:
        self._now = parse_time(at) if isinstance(at, str) else at


def iso(t: datetime) -> str:
    """Canonical UTC timestamp, millisecond precision: 2027-03-01T09:00:00.000Z."""
    u = t.astimezone(UTC)
    return u.strftime("%Y-%m-%dT%H:%M:%S.") + f"{u.microsecond // 1000:03d}Z"


def parse_time(s: str) -> datetime:
    t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timestamps must carry a timezone")
    return t.astimezone(UTC)


def iso_week(t: datetime) -> str:
    """ISO-8601 week label such as 2027-W09: the exposure epoch."""
    y, w, _ = t.astimezone(UTC).isocalendar()
    return f"{y}-W{w:02d}"


def start_of_next_day(t: datetime) -> datetime:
    u = t.astimezone(UTC)
    return datetime(u.year, u.month, u.day, tzinfo=UTC) + DAY
