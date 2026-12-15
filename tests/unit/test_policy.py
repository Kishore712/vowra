from __future__ import annotations

from datetime import UTC, datetime

import pytest

from vowra.node import policy
from vowra.node.policy import Context, evaluate, validate_rule


def ctx(**kw: object) -> Context:
    return Context(**{"hook": "send", "account_id": "a", "kind": "message", **kw})  # type: ignore[arg-type]


def rule(**kw: object) -> dict:
    return validate_rule({"level": "account", "hooks": ["send"], "effect": "allow", **kw})


def test_no_matching_rule_holds() -> None:
    assert evaluate({}, ctx()).effect == "hold"


def test_deny_wins_and_strongest_hold_wins() -> None:
    rules = {"account": [rule(), rule(effect="hold")], "capability": [rule(level="capability", effect="hold_strong", capabilities=["pay.*"])]}
    assert evaluate(rules, ctx(capability="pay.send")).effect == "hold_strong"
    assert evaluate(rules, ctx(capability="ask")).effect == "hold"
    rules["account"].append(rule(effect="deny", kinds=["task"]))
    assert evaluate(rules, ctx(kind="task")).effect == "deny"
    assert evaluate({"account": [rule()]}, ctx()).effect == "allow"


def test_hours_rules_use_the_owner_timezone() -> None:
    r = rule(effect="hold", hours={"from": "09:00", "to": "17:00", "tz": "America/New_York", "outside": True})
    noon_ny = datetime(2026, 12, 14, 17, 0, tzinfo=UTC)  # 12:00 in New York
    night_ny = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)  # 22:00 in New York
    rules = {"account": [rule(), r]}
    assert evaluate(rules, ctx(), at=noon_ny).effect == "allow"
    assert evaluate(rules, ctx(), at=night_ny).effect == "hold"


def test_limits_and_length() -> None:
    rules = {"account": [rule(), rule(effect="deny", limit={"max": 3, "per": "day"}), rule(effect="hold", max_chars=100)]}
    assert evaluate(rules, ctx(chars=10), count=lambda r, c, per: 2).effect == "allow"
    assert evaluate(rules, ctx(chars=10), count=lambda r, c, per: 3).effect == "deny"
    assert evaluate(rules, ctx(chars=500), count=lambda r, c, per: 0).effect == "hold"


def test_expired_rules_do_not_apply() -> None:
    rules = {"account": [rule(), rule(effect="deny", until="2020-01-01T00:00:00Z")]}
    assert evaluate(rules, ctx()).effect == "allow"


@pytest.mark.parametrize(
    "bad",
    [
        {"effect": "maybe"},
        {"hooks": ["fly"]},
        {"level": "planet"},
        {"hours": {"from": "25:00", "to": "26:00"}},
        {"surprise": 1},
        {"limit": {"max": 0, "per": "day"}},
    ],
)
def test_invalid_rules_are_refused(bad: dict) -> None:
    with pytest.raises(policy.RuleError):
        rule(**bad)


def test_presets_are_valid_and_differ() -> None:
    for name in policy.PRESETS:
        for r in policy.preset_rules(name, "rel_1"):
            validate_rule(r)
    restricted = {"relationship": policy.preset_rules("restricted", "rel_1")}
    friend = {"relationship": policy.preset_rules("friend", "rel_1")}
    rc = ctx(hook="receive", kind="task", relationship_id="rel_1")
    assert evaluate(restricted, rc, count=lambda *a: 0).effect == "hold"
    assert evaluate(friend, rc, count=lambda *a: 0).effect == "allow"
    assert policy.describe(policy.preset_rules("friend", "rel_1")[0])


def test_budget_fires_on_the_running_total_not_the_single_item() -> None:
    b = rule(effect="hold_strong", hooks=["send", "respond"], budget={"max": 100, "per": "day"})
    rules = {"account": [rule(hooks=["send", "respond"]), b]}
    used = {"n": 0}

    def usage(r: dict, c: Context, per: str, scope: str) -> int:
        assert (per, scope) == ("day", "relationship")
        return used["n"]

    assert evaluate(rules, ctx(size=60), usage=usage).effect == "allow"
    used["n"] = 60
    assert evaluate(rules, ctx(size=40), usage=usage).effect == "allow"  # exactly at the budget
    assert evaluate(rules, ctx(size=41), usage=usage).effect == "hold_strong"  # small item, large total
    assert evaluate(rules, ctx(size=41)).effect == "allow"  # no usage function: budgets can't be judged and don't fire
    assert "more than 100 characters in a day with this contact" in policy.describe(b)


def test_budget_rules_are_validated() -> None:
    for bad in (
        {"max": 0, "per": "day"},
        {"max": 10, "per": "month"},
        {"max": 10, "per": "day", "scope": "account"},
        {"max": True, "per": "day"},
        {"max": 10, "per": "day", "extra": 1},
        "100",
    ):
        with pytest.raises(policy.RuleError):
            rule(effect="hold", hooks=["send"], budget=bad)
    for hooks in (["*"], ["present"], ["relationship"]):
        with pytest.raises(policy.RuleError):
            rule(effect="hold", hooks=hooks, budget={"max": 10, "per": "day"})
    ok = rule(effect="hold", hooks=["receive"], budget={"max": 10, "per": "week", "scope": "conversation"})
    assert ok["budget"]["scope"] == "conversation"
