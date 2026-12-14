from collections.abc import Iterator
from typing import Any

import pytest

from tests.helpers import MEET_RIGHTS, AgentHandle, World, busy_on
from tests.helpers import raises_code as code
from vowra.gateway.gateway import InvokeRequest
from vowra.util.clock import HOUR

STATUS_RIGHTS = [("status@1", "tell_running_late"), ("status@1", "watch_busy_days")]


class Ctx:
    def __init__(self) -> None:
        self.w = w = World()
        self.alice, self.bob = w.person("Alice"), w.person("Bob")
        self.a_agent: AgentHandle = w.agent(self.alice, [*MEET_RIGHTS, *STATUS_RIGHTS])
        self.a_sees_b, self.b_sees_a = w.connect(self.alice, self.bob, ["meet@1", "status@1"])
        w.app.console.connect_calendar(self.bob.id, busy_on(w.clock, [(9, 12)]))  # type: ignore[arg-type]
        w.grant_meet(self.bob, self.b_sees_a)

    def invoke(self, contract: str, op: str, params: dict[str, Any] | None = None, contact: str | None = None) -> Any:
        return self.w.app.gateway.invoke(self.a_agent.auth(), InvokeRequest(contact or self.a_sees_b, contract, op, params or {}))

    def updates(self) -> list[dict[str, Any]]:
        return self.w.app.gateway.updates(self.a_agent.auth())

    def used(self, data_class: str) -> float:
        limits = self.w.app.gateway.my_limits(self.a_agent.auth(), self.a_sees_b)
        return float(next(x["used"] for x in limits if x["data_class"] == data_class))


@pytest.fixture
def c() -> Iterator[Ctx]:
    ctx = Ctx()
    yield ctx
    ctx.w.close()


# ---------------------------------------------------------------- tell


def test_tell_delivers_typed_values_labelled_as_from_a_peer_agent(c: Ctx) -> None:
    c.w.app.console.grant(c.bob.id, contact=c.b_sees_a, contract="status@1", ops=["tell_running_late"])
    r = c.invoke("status@1", "tell_running_late", {"minutes": 10})
    assert r.state == "delivered"
    [u] = c.w.app.console.updates(c.bob.id)
    assert (u["type"], u["result"], u["integrity"], u["contact_pid"]) == ("delivery", {"minutes": 10}, "peer-agent", c.b_sees_a)


def test_tell_is_refused_without_a_grant_and_by_the_tellers_own_deny_norm(c: Ctx) -> None:
    assert c.invoke("status@1", "tell_running_late", {"minutes": 10}).code == "not_permitted"
    c.w.app.console.grant(c.bob.id, contact=c.b_sees_a, contract="status@1", ops=["tell_running_late"])
    c.w.app.console.add_deny_norm(c.alice.id, "status@1/lateness")
    assert c.invoke("status@1", "tell_running_late", {"minutes": 10}).code == "not_permitted"


# ---------------------------------------------------------------- watch


def grant_watch(c: Ctx) -> None:
    c.w.app.console.set_coalition_budget(c.bob.id, "status@1/busy_days", 14)
    c.w.app.console.grant(c.bob.id, contact=c.b_sees_a, contract="status@1", ops=["watch_busy_days"], budgets={"busy_days": 7})


def test_watch_delivers_the_first_answer_then_only_changes(c: Ctx) -> None:
    grant_watch(c)
    r = c.invoke("status@1", "watch_busy_days", {"window_days": 3})
    assert r.state == "active"
    assert len(r.result["days"]) == 1
    assert c.w.app.gateway.refresh_watches() == 0, "nothing changed"
    c.w.app.console.set_busy(c.bob.id, [*busy_on(c.w.clock, [(9, 12)]), *busy_on(c.w.clock, [(10, 11)], 2)])  # type: ignore[list-item]
    watch = [u for u in c.updates() if u["type"] == "watch"]
    assert len(watch) == 2
    assert len(watch[1]["result"]["days"]) == 2


def test_watch_ends_when_the_grant_is_revoked(c: Ctx) -> None:
    grant_watch(c)
    r = c.invoke("status@1", "watch_busy_days", {"window_days": 3})
    g = c.w.app.authority.active_grant(c.bob.id, c.alice.id, "status@1")
    assert g is not None
    c.w.app.console.revoke_grant(c.bob.id, g.id)
    c.w.app.gateway.refresh_watches()
    assert c.w.app.gateway.get_interaction(r.interaction_id).state == "refused"
    assert c.updates()[-1]["type"] == "refused"
    assert c.w.app.db.find("subscription", k1="active") == []


def test_watch_needs_a_connected_source(c: Ctx) -> None:
    grant_watch(c)
    carol = c.w.person("Carol")
    a_sees_c, c_sees_a = c.w.connect(c.alice, carol, ["status@1"])
    c.w.app.console.set_coalition_budget(carol.id, "status@1/busy_days", 7)
    c.w.app.console.grant(carol.id, contact=c_sees_a, contract="status@1", ops=["watch_busy_days"], budgets={"busy_days": 7})
    assert c.invoke("status@1", "watch_busy_days", {"window_days": 3}, contact=a_sees_c).code == "generic"


# ------------------------------------------------------ path H and liveness


def test_path_h_routes_to_the_owner_when_no_agent_may_answer(c: Ctx) -> None:
    r = c.invoke("meet@1", "ask_meeting_format")
    [q] = c.w.app.console.questions(c.bob.id)
    assert q["path"] == "human"
    assert "format" in q["returns"]
    c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "either"})
    ix = c.w.app.gateway.get_interaction(r.interaction_id)
    assert (ix.state, ix.path, ix.provenance) == ("delivered", "human", {"format": "human"})


def test_owner_answers_are_validated_and_single_use(c: Ctx) -> None:
    c.invoke("meet@1", "ask_meeting_format")
    [q] = c.w.app.console.questions(c.bob.id)
    with code("invalid_request"):
        c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "by carrier pigeon"})
    with code("not_found"):
        c.w.app.console.answer_question(c.alice.id, q["id"], {"format": "video"})
    c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "video"})
    with code("conflict"):
        c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "video"})


def test_unanswered_questions_lapse_and_free_the_reservation(c: Ctx) -> None:
    r = c.invoke("meet@1", "ask_meeting_format")
    assert c.used("meeting_format") > 0, "reserved"
    c.w.clock.advance(25 * HOUR)
    assert c.w.app.gateway.sweep() == {"lapsed_tasks": 1, "lapsed_consents": 0}
    assert c.w.app.gateway.get_interaction(r.interaction_id).state == "lapsed"
    assert c.used("meeting_format") == 0
    [q] = c.w.app.db.find("task")
    with code("conflict"):
        c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "video"})


def test_answering_after_the_deadline_but_before_the_sweep_is_refused(c: Ctx) -> None:
    c.invoke("meet@1", "ask_meeting_format")
    [q] = c.w.app.console.questions(c.bob.id)
    c.w.clock.advance(25 * HOUR)
    with code("lapsed"):
        c.w.app.console.answer_question(c.bob.id, q["id"], {"format": "video"})


def test_refuses_when_no_fulfilment_path_exists(c: Ctx) -> None:
    carol = c.w.person("Carol")
    a_sees_c, c_sees_a = c.w.connect(c.alice, carol)
    c.w.grant_meet(carol, c_sees_a)
    r = c.invoke("meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30}, contact=a_sees_c)
    assert r.code == "generic"
    assert any("no fulfilment path available" in d["detail"] for d in c.w.app.console.activity(carol.id))


def test_bits_allotment_is_enforced_by_worst_case_reservation(c: Ctx) -> None:
    carol = c.w.person("Carol")
    a_sees_c, c_sees_a = c.w.connect(c.alice, carol)
    c.w.grant_meet(carol, c_sees_a, meeting_format=2)  # one answer is 1.58 bits
    assert c.invoke("meet@1", "ask_meeting_format", contact=a_sees_c).state == "awaiting_fulfilment"
    assert c.invoke("meet@1", "ask_meeting_format", contact=a_sees_c).code == "budget"


# ---------------------------------------------------------- propose


def propose_first_slot(c: Ctx) -> str:
    slots = c.invoke("meet@1", "ask_availability", {"window_days": 2, "duration_minutes": 60}).result["slots"]
    return str(c.invoke("meet@1", "propose_meeting", {"slot_ref": slots[0]["ref"], "format": "video"}).interaction_id)


def test_decline_is_recorded_and_the_requester_told(c: Ctx) -> None:
    ix_id = propose_first_slot(c)
    [consent] = c.w.app.console.pending_consents(c.bob.id)
    c.w.app.console.decline_consent(c.bob.id, consent["id"])
    assert c.w.app.gateway.get_interaction(ix_id).state == "declined"
    assert c.updates()[-1]["type"] == "declined"
    assert any(r["entry"]["record"]["type"] == "consent" for r in c.w.app.console.receipts(c.alice.id))


def test_an_unanswered_proposal_lapses_when_its_consent_expires(c: Ctx) -> None:
    ix_id = propose_first_slot(c)
    c.w.clock.advance(25 * HOUR)
    assert c.w.app.gateway.sweep() == {"lapsed_tasks": 0, "lapsed_consents": 1}
    assert c.w.app.gateway.get_interaction(ix_id).state == "lapsed"


def test_a_new_proposal_supersedes_the_open_one(c: Ctx) -> None:
    first = propose_first_slot(c)
    second = propose_first_slot(c)
    assert c.w.app.gateway.get_interaction(first).state == "superseded"
    [consent] = c.w.app.console.pending_consents(c.bob.id)
    assert consent["revision"] == 2
    assert consent["interaction_id"] == second


def test_approving_twice_does_not_create_two_meetings(c: Ctx) -> None:
    propose_first_slot(c)
    [consent] = c.w.app.console.pending_consents(c.bob.id)
    sig = c.bob.key.sign(consent["signing_message"])
    c.w.app.console.approve_consent(c.bob.id, consent["id"], sig)
    with code("conflict"):
        c.w.app.console.approve_consent(c.bob.id, consent["id"], sig)
    assert len(c.w.app.console.calendar_events(c.bob.id)) == 1


def test_an_unknown_effect_outcome_is_reported_and_settled_on_reconciliation(c: Ctx) -> None:
    propose_first_slot(c)
    [consent] = c.w.app.console.pending_consents(c.bob.id)
    c.w.app.calendar.inject_failure("unreachable")
    c.w.app.console.connect_calendar(c.alice.id)
    _, effects = c.w.approve(c.bob, consent["id"])
    assert [e.state for e in effects] == ["outcome_unknown", "outcome_unknown"]
    c.w.app.calendar.inject_failure("none")
    assert [e.state for e in c.w.app.executor.reconcile_unknown(lambda e: [e.owner_id])] == ["failed", "failed"]
    assert any(u["type"] == "effect" and u["result"]["state"] == "outcome_unknown" for u in c.w.app.console.updates(c.bob.id))
    eff = c.w.app.console.effects(c.bob.id, effects[0].interaction_id)
    assert [e.owner_id for e in eff] == [c.bob.id]


def test_act_ops_cannot_be_invoked_directly(c: Ctx) -> None:
    with code("invalid_request"):
        c.invoke("meet@1", "create_calendar_event")
    with code("invalid_request"):
        c.invoke("meet@1", "drop_tables")


def test_rate_limit_per_contact_per_hour(c: Ctx) -> None:
    carol = c.w.person("Carol")
    a_sees_c, c_sees_a = c.w.connect(c.alice, carol)
    c.w.app.console.connect_calendar(carol.id)
    c.w.grant_meet(carol, c_sees_a, rate_limit_per_hour=2)
    for _ in range(2):
        c.invoke("meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30}, contact=a_sees_c)
    with code("rate_limited"):
        c.invoke("meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30}, contact=a_sees_c)
    c.w.clock.advance(2 * HOUR)
    c.invoke("meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30}, contact=a_sees_c)
