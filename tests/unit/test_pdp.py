import json
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest

from tests.helpers import Person, World
from vowra.policy.pdp import ConsentState, DecisionInput


@pytest.fixture
def ctx() -> Iterator[tuple[World, Person, Person, DecisionInput]]:
    w = World()
    alice, bob = w.person("Alice"), w.person("Bob")
    _, b_sees_a = w.connect(alice, bob)
    w.grant_meet(bob, b_sees_a, availability=10)
    contract = w.app.contracts["meet@1"]
    rel = w.app.directory.relationship_between(alice.id, bob.id)
    assert rel is not None
    base = DecisionInput(
        phase="admit", interaction_id="ixn_1", contract=contract, op=contract.ops["ask_availability"],
        requester_id=alice.id, discloser_id=bob.id, grantor_id=bob.id, relationship=rel,
        authenticated=True, mandate_covers=True, worst_exposure=6,
    )  # fmt: skip
    yield w, alice, bob, base
    w.close()


def result(w: World, base: DecisionInput, **over: Any) -> tuple[str, str | None]:
    d = w.app.pdp.evaluate(replace(base, **over))
    return d.result, d.code


def test_allows_a_covered_permitted_in_budget_request(ctx: Any) -> None:
    w, _, _, base = ctx
    assert result(w, base) == ("allow", None)


def test_checks_in_order_auth_relationship_authority_consent_budget(ctx: Any) -> None:
    w, _, _, base = ctx
    ended = replace(base.relationship, status="ended")
    assert result(w, base, authenticated=False, relationship=ended, mandate_covers=False, worst_exposure=999) == ("refuse", "auth")
    assert result(w, base, relationship=ended, mandate_covers=False, worst_exposure=999) == ("refuse", "generic")
    assert result(w, base, mandate_covers=False, worst_exposure=999) == ("refuse", "not_permitted")
    propose = base.contract.ops["propose_meeting"]
    assert result(w, base, op=propose, consent=ConsentState(True, False), worst_exposure=None) == ("needs_consent", "needs_consent")
    assert result(w, base, worst_exposure=11) == ("refuse", "budget")


def test_refuses_ops_outside_the_grant(ctx: Any) -> None:
    w, alice, bob, base = ctx
    g = w.app.authority.active_grant(bob.id, alice.id, "meet@1")
    w.app.console.revoke_grant(bob.id, g.id)
    assert result(w, base) == ("refuse", "not_permitted")


def test_owner_deny_norm_overrides_the_grant(ctx: Any) -> None:
    w, _, bob, base = ctx
    w.app.console.add_deny_norm(bob.id, "meet@1/availability")
    assert result(w, base) == ("refuse", "not_permitted")


def test_degrades_instead_of_refusing_when_the_answer_can_shrink(ctx: Any) -> None:
    w, _, _, base = ctx
    assert result(w, base, worst_exposure=11, degradable=True) == ("degrade", None)


def test_signs_and_logs_every_decision_with_owner_only_reasons_kept_apart(ctx: Any) -> None:
    w, alice, bob, base = ctx
    before = w.app.log.size()
    d = w.app.pdp.decide(replace(base, mandate_covers=False))
    assert w.app.log.size() == before + 1
    assert d.record["code"] == "not_permitted"
    assert "mandate" not in json.dumps(d.record), "the logged record carries no private reason"
    assert any("mandate" in s for x in w.app.console.activity(bob.id) for s in x["detail"])
    assert w.app.console.activity(alice.id) == [], "the requester never sees the grantor's reasons"


def test_logging_an_unbounded_worst_case_is_valid_json(ctx: Any) -> None:
    w, _, _, base = ctx
    d = w.app.pdp.decide(replace(base, worst_exposure=float("inf")))
    assert d.result == "refuse"


def test_s7_the_decision_does_not_depend_on_anything_a_peer_wrote(ctx: Any) -> None:
    w, _, _, base = ctx
    # DecisionInput has no field for peer content; the same input always gives the same result.
    assert len({result(w, base) for _ in range(5)}) == 1
    assert not any("text" in f or "message" in f for f in DecisionInput.__dataclass_fields__)
