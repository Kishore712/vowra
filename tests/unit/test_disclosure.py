from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest

from tests.helpers import busy_on
from vowra.fulfilment.calendar import CalendarProvider
from vowra.fulfilment.disclosure import BudgetExhausted, DisclosureEngine, ProjectionInput
from vowra.store.db import Db
from vowra.util.clock import ManualClock, parse_time

clock = ManualClock()


def engine_with(busy: list[tuple[float, float]], day_offset: int = 1) -> tuple[CalendarProvider, DisclosureEngine]:
    cal = CalendarProvider(Db())
    cal.connect("bob", busy_on(clock, busy, day_offset))  # type: ignore[arg-type]
    return cal, DisclosureEngine(cal)


def ident(a: list[str]) -> list[str]:
    return a


def inp(**over: Any) -> ProjectionInput:
    base = ProjectionInput(
        discloser_id="bob", recipient_id="alice", selection_secret="secret", epoch="2027-W09", now=clock.now(),
        params={"window_days": 1, "duration_minutes": 60}, max_items=3, grid_minutes=30, remaining_atoms=100, new_atoms=ident,
    )  # fmt: skip
    return replace(base, **over)


def overlaps(s: dict[str, str], b: dict[str, str]) -> bool:
    return parse_time(s["start"]) < parse_time(b["end"]) and parse_time(b["start"]) < parse_time(s["end"])


def test_returns_only_free_working_hour_grid_aligned_slots() -> None:
    cal, engine = engine_with([(9, 12), (14, 15)])
    p = engine.project("free_slots", inp())
    assert len(p.slots) == 3
    busy = cal.busy("bob", datetime(2000, 1, 1, tzinfo=UTC), datetime(2100, 1, 1, tzinfo=UTC))
    for s in p.slots:
        assert not any(overlaps(dict(s), dict(b)) for b in busy)  # type: ignore[arg-type]
        start = parse_time(s["start"])
        assert start.hour >= 9 and start.hour + 1 <= 18
        assert start.minute == 0
    assert len(p.atoms) == 6  # 3 slots x two 30-minute cells


def test_same_slots_for_same_contact_and_epoch_and_different_ones_elsewhere() -> None:
    _, engine = engine_with([])
    a = engine.project("free_slots", inp()).slots
    assert engine.project("free_slots", inp()).slots == a
    others = [engine.project("free_slots", inp(recipient_id=r)).slots for r in ["carol", "dan", "erin", "fay", "gus"]]
    assert any(o != a for o in others), "keyed selection should vary by contact"


def test_stays_within_the_remaining_allotment_and_marks_degraded() -> None:
    _, engine = engine_with([])
    p = engine.project("free_slots", inp(remaining_atoms=2))
    assert len(p.slots) == 1
    assert p.degraded
    with pytest.raises(BudgetExhausted):
        engine.project("free_slots", inp(remaining_atoms=1))


def test_already_known_slots_cost_nothing_when_the_allotment_is_spent() -> None:
    _, engine = engine_with([])
    first = engine.project("free_slots", inp())
    known = set(first.atoms)
    filt: Callable[[list[str]], list[str]] = lambda a: [x for x in a if x not in known]  # noqa: E731
    again = engine.project("free_slots", inp(remaining_atoms=0, new_atoms=filt))
    assert again.slots == first.slots


def test_charges_for_revealing_the_whole_pool_when_fewer_slots_are_free() -> None:
    _, engine = engine_with([(9, 16)])  # only 16-17 and 17-18 free
    p = engine.project("free_slots", inp())
    assert len(p.slots) == 2
    assert len(p.atoms) > 4, "the not-free remainder must be charged"
    assert any(a.startswith("notfree:") for a in p.atoms)


def test_degrades_instead_of_charging_the_remainder_when_it_does_not_fit() -> None:
    _, engine = engine_with([(9, 16)])
    p = engine.project("free_slots", inp(remaining_atoms=4))
    assert len(p.slots) == 2
    assert p.degraded
    assert not any(a.startswith("notfree:") for a in p.atoms)


def test_empty_answer_when_nothing_is_free() -> None:
    _, engine = engine_with([(0, 24)])
    assert engine.project("free_slots", inp()).slots == []


def test_knows_which_owners_it_can_answer_for() -> None:
    _, engine = engine_with([])
    assert engine.can_answer("free_slots", "bob")
    assert not engine.can_answer("free_slots", "nobody")
    assert not engine.can_answer("read_email", "bob")
    with pytest.raises(ValueError):
        engine.project("read_email", inp())


def test_busy_days_lists_days_with_busy_time_and_charges_one_atom_per_day() -> None:
    _, engine = engine_with([(10, 11)], 2)
    p = engine.project("busy_days", inp(params={"window_days": 3}, max_items=7, grid_minutes=1440))
    assert len(p.days) == 1
    assert len(p.atoms) == 3
    with pytest.raises(BudgetExhausted):
        engine.project("busy_days", inp(params={"window_days": 3}, remaining_atoms=2))


def test_calendar_rejects_inverted_intervals_and_unknown_owners() -> None:
    cal = CalendarProvider(Db())
    with pytest.raises(ValueError):
        cal.connect("x", [{"start": "2027-03-02T10:00:00Z", "end": "2027-03-02T09:00:00Z"}])
    with pytest.raises(ValueError):
        cal.set_busy("nobody", [])
    assert cal.events("nobody") == []
    assert cal.busy("nobody", clock.now(), clock.now()) == []
