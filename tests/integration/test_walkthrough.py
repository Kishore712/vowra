"""The end-to-end meeting walkthrough (docs/ARCHITECTURE.md), step by step, in process.
The steps share one World and run in order."""

from collections.abc import Iterator
from typing import Any

import pytest

from tests.helpers import World, busy_on
from vowra.gateway.gateway import InvokeRequest
from vowra.tlog.receipts import verify_receipt


class Story:
    def __init__(self) -> None:
        self.w = World()
        w = self.w
        self.alice, self.bob = w.person("Alice"), w.person("Bob")
        self.a_agent, self.b_agent = w.agent(self.alice), w.agent(self.bob)
        self.a_sees_b, self.b_sees_a = w.connect(self.alice, self.bob)
        w.app.console.connect_calendar(self.alice.id)
        w.app.console.connect_calendar(self.bob.id, busy_on(w.clock, [(9, 12), (14, 15)]))  # type: ignore[arg-type]
        w.grant_meet(self.bob, self.b_sees_a)
        self.slots: list[dict[str, str]] = []

    def ask(self, op: str, params: dict[str, Any] | None = None) -> Any:
        return self.w.app.gateway.invoke(self.a_agent.auth(), InvokeRequest(self.a_sees_b, "meet@1", op, params or {}))

    def used(self, data_class: str) -> float:
        limits = self.w.app.gateway.my_limits(self.a_agent.auth(), self.a_sees_b)
        return float(next(x["used"] for x in limits if x["data_class"] == data_class))


@pytest.fixture(scope="module")
def s() -> Iterator[Story]:
    story = Story()
    yield story
    story.w.close()


def test_1_alices_agent_discovers_what_bob_granted(s: Story) -> None:
    d = s.w.app.gateway.describe(s.a_agent.auth(), s.a_sees_b)
    assert [o["tool"] for o in d["ops"]] == ["meet_ask_availability", "meet_ask_meeting_format", "meet_propose_meeting"]
    # Alice granted nothing to Bob.
    assert s.w.app.gateway.describe(s.b_agent.auth(), s.b_sees_a)["ops"] == []
    assert len(s.w.app.gateway.describe(s.a_agent.auth())["ops"]) == 5  # every op the service knows


def test_2_availability_is_answered_from_bobs_calendar_with_release_refs(s: Story) -> None:
    r = s.ask("ask_availability", {"window_days": 2, "duration_minutes": 60})
    assert r.state == "delivered"
    assert r.provenance == {"slots": "source"}
    s.slots = r.result["slots"]
    assert len(s.slots) == 3
    assert all(x["ref"].startswith("rel_") and len(x["ref"]) == 36 for x in s.slots)


def test_3_asking_again_this_week_returns_the_same_times_and_costs_nothing(s: Story) -> None:
    before = s.used("availability")
    r = s.ask("ask_availability", {"window_days": 2, "duration_minutes": 60})
    assert [x["start"] for x in r.result["slots"]] == [x["start"] for x in s.slots]
    assert s.used("availability") == before


def test_4_meeting_format_becomes_a_task_for_bobs_agent_path_a(s: Story) -> None:
    r = s.ask("ask_meeting_format")
    assert r.state == "awaiting_fulfilment"
    [task] = s.w.app.gateway.pending_tasks(s.b_agent.auth())
    assert task["summary"] == "Alice asks: Ask whether the contact prefers to meet in person or by video."
    assert task["tool"] == "meet_ask_meeting_format"
    assert s.w.app.gateway.answer_task(s.b_agent.auth(), task["id"], {"format": "video"}) == {"status": "released"}
    ix = s.w.app.gateway.get_interaction(r.interaction_id)
    assert (ix.state, ix.result) == ("delivered", {"format": "video"})
    update = next(u for u in s.w.app.gateway.updates(s.a_agent.auth()) if u["interaction_id"] == r.interaction_id)
    assert update["integrity"] == "peer-agent"


def test_5_propose_waits_for_bobs_approval_of_the_exact_digest(s: Story) -> None:
    r = s.ask("propose_meeting", {"slot_ref": s.slots[0]["ref"], "format": "video"})
    assert (r.state, r.code) == ("awaiting_consent", "needs_consent")
    [c] = s.w.app.console.pending_consents(s.bob.id)
    assert c["object"]["details"] == {"start": s.slots[0]["start"], "end": s.slots[0]["end"], "format": "video"}
    assert c["signing_message"] == f"vowra-consent-v1:{c['digest']}"


def test_6_bob_approves_and_the_meeting_is_written_to_both_calendars(s: Story) -> None:
    [c] = s.w.app.console.pending_consents(s.bob.id)
    ix, effects = s.w.approve(s.bob, c["id"])
    assert ix.state == "confirmed"
    assert [e.state for e in effects] == ["done", "done"]
    for p in (s.alice, s.bob):
        [event] = s.w.app.console.calendar_events(p.id)
        assert event["start"] == s.slots[0]["start"]
    assert s.w.app.console.calendar_events(s.bob.id)[0]["title"] == "Meeting with Alice"
    assert s.w.app.console.calendar_events(s.alice.id)[0]["title"] == "Meeting with Bob"


def test_7_alices_updates_tell_the_whole_story_in_order(s: Story) -> None:
    types = [u["type"] for u in s.w.app.gateway.updates(s.a_agent.auth())]
    assert types == ["result", "result", "result", "awaiting_consent", "confirmed", "effect"]


def test_8_bobs_exposure_view_shows_what_alice_learned(s: Story) -> None:
    rows = s.w.app.console.exposure(s.bob.id)["rows"]
    avail = next(r for r in rows if r["data_class"] == "meet@1/availability")
    assert (avail["used"], avail["allotment"], avail["display_name"]) == (6, 24, "Alice")


def test_9_every_receipt_both_owners_hold_verifies(s: Story) -> None:
    for p in (s.alice, s.bob):
        receipts = s.w.app.console.receipts(p.id, True)
        assert len(receipts) >= 10
        for r in receipts:
            assert verify_receipt(r, s.w.app.log.origin, s.w.app.log.public_key_hex).ok


def test_10_the_log_never_holds_names_ids_or_payloads_in_the_clear(s: Story) -> None:
    blob = "".join(r["commitment"] for r in s.w.app.db.fetchall("SELECT commitment FROM log_leaves"))
    for secret in (s.alice.id, s.bob.id, s.a_sees_b, "video", s.slots[0]["start"]):
        assert secret not in blob


def test_11_the_responder_sees_the_interaction_without_the_requesters_credentials(s: Story) -> None:
    ix_id = s.w.app.console.updates(s.bob.id)[0]["interaction_id"]
    view = s.w.app.console.interaction(s.bob.id, ix_id)
    assert "presented_mandate" not in view and "requester_connection_id" not in view
    assert "requester_agent_id" in s.w.app.console.interaction(s.alice.id, ix_id)
