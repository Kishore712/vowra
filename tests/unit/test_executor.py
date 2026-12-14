from collections.abc import Iterator

import pytest

from tests.helpers import World
from vowra.executor.executor import EffectRequest
from vowra.util.errors import VowraError


@pytest.fixture
def setup() -> Iterator[tuple[World, str]]:
    w = World()
    owner_id = w.person("Bob").id
    w.app.calendar.connect(owner_id)
    yield w, owner_id
    w.close()


def request(owner_id: str, key: str, recheck=lambda: None) -> EffectRequest:  # type: ignore[no-untyped-def]
    return EffectRequest(
        interaction_id="ixn_1", owner_id=owner_id, action="calendar_write",
        details={"start": "2027-03-02T15:00:00.000Z", "end": "2027-03-02T16:00:00.000Z", "title": "Meeting"},
        idempotency_key=key, receipt_owners=[owner_id], recheck=recheck,
    )  # fmt: skip


def test_executes_once_and_returns_the_same_outcome_on_repeat(setup: tuple[World, str]) -> None:
    w, o = setup
    a = w.app.executor.execute(request(o, "k1"))
    b = w.app.executor.execute(request(o, "k1"))
    assert a.state == "done"
    assert b.id == a.id
    assert len(w.app.calendar.events(o)) == 1


def test_timeout_after_the_write_reconciles_as_done_without_writing_twice(setup: tuple[World, str]) -> None:
    w, o = setup
    w.app.calendar.inject_failure("timeout_after_write")
    e = w.app.executor.execute(request(o, "k2"))
    assert e.state == "done"
    assert e.external_id
    assert len(w.app.calendar.events(o)) == 1


def test_failure_before_the_write_reconciles_as_failed(setup: tuple[World, str]) -> None:
    w, o = setup
    w.app.calendar.inject_failure("fail_before_write")
    assert w.app.executor.execute(request(o, "k3")).state == "failed"
    assert w.app.calendar.events(o) == []


def test_outcome_unknown_is_reported_and_never_retried_blindly(setup: tuple[World, str]) -> None:
    w, o = setup
    w.app.calendar.inject_failure("unreachable")
    assert w.app.executor.execute(request(o, "k4")).state == "outcome_unknown"
    assert [x.state for x in w.app.executor.reconcile_unknown(lambda _e: [o])] == ["outcome_unknown"]
    w.app.calendar.inject_failure("none")
    assert [x.state for x in w.app.executor.reconcile_unknown(lambda _e: [o])] == ["failed"]
    assert w.app.calendar.events(o) == [], "reconciliation reads, it does not re-send"


def test_does_nothing_when_the_recheck_at_t_star_fails(setup: tuple[World, str]) -> None:
    w, o = setup

    def fail() -> None:
        raise VowraError("not_permitted", "revoked")

    with pytest.raises(VowraError):
        w.app.executor.execute(request(o, "k5", fail))
    assert w.app.executor.find("k5") is None
    assert w.app.calendar.events(o) == []


def test_logs_a_receipt_for_every_settled_effect(setup: tuple[World, str]) -> None:
    w, o = setup
    w.app.executor.execute(request(o, "k6"))
    records = [r["entry"]["record"] for r in w.app.console.receipts(o)]
    assert any(r["type"] == "effect" and r["state"] == "done" for r in records)
