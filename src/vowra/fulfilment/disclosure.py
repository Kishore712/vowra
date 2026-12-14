"""Disclosure Engine. Computes answers
from approved sources with deterministic projections. No agent and no
language model is involved, so nothing can be injected into these answers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

from vowra.fulfilment.calendar import FreeBusySource, Interval
from vowra.util.canonical import hmac_sha256
from vowra.util.clock import DAY, iso, parse_time, start_of_next_day

WORKING_HOURS = (9, 18)


class BudgetExhausted(Exception):
    def __init__(self) -> None:
        super().__init__("exposure allotment exhausted")


@dataclass(frozen=True)
class ProjectionInput:
    discloser_id: str
    recipient_id: str
    #: Per-owner secret for keyed selection.
    selection_secret: str
    epoch: str
    now: datetime
    params: dict[str, Any]
    max_items: int
    grid_minutes: int
    #: How many *new* atoms the contact's allotment still allows.
    remaining_atoms: float
    #: Filters out atoms the contact already knows (repeats are free).
    new_atoms: Callable[[list[str]], list[str]]


@dataclass
class Projection:
    kind: Literal["slot_list", "day_list"]
    #: Protected atoms the answer lets the contact determine.
    atoms: list[str]
    #: True when the allotment allowed fewer items than the contract maximum.
    degraded: bool
    slots: list[Interval] = field(default_factory=list)
    days: list[str] = field(default_factory=list)


@dataclass
class _Candidate:
    start: datetime
    end: datetime
    cells: list[str]
    free: bool


class DisclosureEngine:
    def __init__(self, source: FreeBusySource) -> None:
        self.source = source

    def can_answer(self, projection: str, owner_id: str) -> bool:
        return projection in ("free_slots", "busy_days") and self.source.is_connected(owner_id)

    def project(self, projection: str, inp: ProjectionInput) -> Projection:
        if projection == "free_slots":
            return self._free_slots(inp)
        if projection == "busy_days":
            return self._busy_days(inp)
        raise ValueError(f"unknown projection {projection}")

    def _free_slots(self, inp: ProjectionInput) -> Projection:
        """Up to `max_items` free slots on a fixed, non-overlapping grid inside
        working hours. Which free slots are shown is decided by a keyed PRF
        over (contact, epoch, slot), so asking again in the same epoch returns
        the same slots and cannot sample new ones."""
        window_days = int(inp.params["window_days"])
        duration = timedelta(minutes=int(inp.params["duration_minutes"]))
        grid = timedelta(minutes=inp.grid_minutes)
        start = start_of_next_day(inp.now)
        busy = [(_t(b["start"]), _t(b["end"])) for b in self.source.busy(inp.discloser_id, start, start + window_days * DAY)]

        candidates: list[_Candidate] = []
        for d in range(window_days):
            day = start + d * DAY
            t, day_end = day + timedelta(hours=WORKING_HOURS[0]), day + timedelta(hours=WORKING_HOURS[1])
            while t + duration <= day_end:
                e = t + duration
                cells, cell = [], t
                while cell < e:
                    cells.append(iso(cell))
                    cell += grid
                candidates.append(_Candidate(t, e, cells, not any(bs < e and be > t for bs, be in busy)))
                t = e
        pool = [c for c in candidates if c.free]
        ranked = sorted(pool, key=lambda c: hmac_sha256(inp.selection_secret, f"{inp.recipient_id}|{inp.epoch}|{iso(c.start)}"))

        chosen: list[_Candidate] = []
        budget = inp.remaining_atoms
        for c in ranked:
            if len(chosen) >= inp.max_items:
                break
            cost = len(inp.new_atoms(c.cells))
            if cost <= budget:
                chosen.append(c)
                budget -= cost
        atoms = [cell for c in chosen for cell in c.cells]
        degraded = len(chosen) < min(inp.max_items, len(pool))
        if pool and not chosen:
            raise BudgetExhausted()
        # A pool smaller than requested reveals the exact pool, so every other
        # candidate is known to be not fully free: charge one atom each.
        if not degraded and len(pool) < inp.max_items:
            not_free = [f"notfree:{iso(c.start)}" for c in candidates if not c.free]
            if len(inp.new_atoms(atoms)) + len(inp.new_atoms(not_free)) > inp.remaining_atoms:
                if not atoms:
                    raise BudgetExhausted()
                degraded = True
            else:
                atoms += not_free
        chosen.sort(key=lambda c: c.start)
        return Projection("slot_list", atoms, degraded, slots=[{"start": iso(c.start), "end": iso(c.end)} for c in chosen])

    def _busy_days(self, inp: ProjectionInput) -> Projection:
        """Which days in the window have any busy time. One atom per day."""
        window_days = min(int(inp.params.get("window_days", 7)), inp.max_items)
        start = start_of_next_day(inp.now)
        days, atoms = [], []
        for d in range(window_days):
            frm = start + d * DAY
            label = frm.date().isoformat()
            atoms.append(f"day:{label}")
            if self.source.busy(inp.discloser_id, frm, frm + DAY):
                days.append(label)
        if len(inp.new_atoms(atoms)) > inp.remaining_atoms:
            raise BudgetExhausted()
        return Projection("day_list", atoms, False, days=days)


def _t(s: str) -> datetime:
    return parse_time(s)
