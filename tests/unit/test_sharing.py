"""The scan, declarations, fixed formats and the default decision order."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from vowra.node import policy, sharing
from vowra.util import now

DAY = (now() + timedelta(days=3)).strftime("%Y-%m-%d")


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1111",
        "card:4111-1111-1111-1111 exp 12/29",
        "4111\n1111\n1111\n1111",
        "4111​1111​1111​1111",
        "４１１１ １１１１ １１１１ １１１１",
        "no. 7 4111 1111 1111 1111 12",
        "3782 822463 10005",
        "AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "ghp_" + "a1B2" * 9,
        "123-45-6789",
        "my SSN is 123456789",
        "AB 12 34 56 C",
        "ABCPE1234F",
        "2341 2341 2346",
    ],
)
def test_scan_finds_what_must_never_leave(text: str) -> None:
    assert sharing.scan(text)[0], text


@pytest.mark.parametrize(
    "text", ["Wednesday works, after 7", "order 1234 5678 9012 3456", "2026-12-18T18:00 to 2026-12-18T21:00", "call in 10 minutes", "2341 2341 2341"]
)
def test_scan_leaves_ordinary_text_alone(text: str) -> None:
    assert sharing.scan(text) == ([], []), text


@pytest.mark.parametrize("text", ["+44 20 7946 0958", "(415) 555-0132", "98765 43210", "12 Elm Street", "NW1 4AB", "the password is hunter2"])
def test_scan_finds_what_needs_the_owner(text: str) -> None:
    secrets, private = sharing.scan(text)
    assert not secrets and private, text


def test_scan_sees_data_parts_and_values_split_across_parts() -> None:
    parts = [{"type": "data", "data": {"a": {"b": ["4111 1111"]}}}, {"type": "text", "text": "1111 1111"}]
    assert sharing.scan(sharing.text_of(parts))[0] == ["a card number"]
    assert sharing.scan(sharing.text_of([{"type": "data", "data": {"4111111111111111": 1}}]))[0]
    assert sharing.scan(sharing.text_of([{"type": "data", "data": {"n": 4111111111111111}}]))[0]


def test_protected_values_match_whatever_the_spacing() -> None:
    values = [{"label": "Door code", "value": "Blue-4417"}]
    for t in ("the code is blue 4417", "B L U E 4 4 1 7", "BLUE.4417"):
        assert sharing.scan(t, values)[1] == ["your protected value 'Door code'"]
    with pytest.raises(sharing.SharingError):
        sharing.protected_value("12")


def test_checksums() -> None:
    assert sharing.verhoeff("2363") and not sharing.verhoeff("2364")
    assert sharing.luhn("4111111111111111") and not sharing.luhn("4111111111111112")


def _share(**kw: Any) -> dict[str, Any]:
    return {"shares": [{"type": "availability", "source": "calendar", "sensitivity": "personal", **kw}], "unsure": False}


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        "nothing",
        {"shares": "none"},
        {"shares": [], "unsure": "no"},
        {"shares": [], "note": "x"},
        _share(source="moon"),
        _share(sensitivity="low"),
        _share(type=""),
        _share(source="contact"),
        _share(extra=1),
    ],
)
def test_incomplete_declarations_are_refused(bad: Any) -> None:
    with pytest.raises(sharing.SharingError):
        sharing.validate_declaration(bad)


def _decide(declaration: dict[str, Any] | None = None, **kw: Any) -> str:
    base: dict[str, Any] = {"secrets": [], "conflict": None, "private": [], "trusted": True, "new": False, "fixed": False, "private_access": True}
    return sharing.default_decision(sharing.validate_declaration(declaration or _share()), **{**base, **kw})[0]


def test_default_order() -> None:
    assert _decide(fixed=True) == "allow"
    assert _decide() == "hold"
    assert _decide(private_access=False) == "allow"
    for stop in ({"conflict": "x"}, {"private": ["x"]}, {"trusted": False}, {"new": True}):
        assert _decide(fixed=True, private_access=False, **stop) == "hold"
    assert _decide({**_share(), "unsure": True}, fixed=True) == "hold"
    assert _decide(_share(sensitivity="confidential"), fixed=True) == "hold"
    assert _decide(_share(sensitivity="secret"), fixed=True) == "deny"
    assert _decide({**_share(), "unsure": True}, secrets=["a card number"]) == "deny"


def test_fixed_formats_have_no_room_for_anything_else() -> None:
    ok = {"free": [{"start": f"{DAY}T18:00", "end": f"{DAY}T21:00"}]}
    assert sharing.fits("availability", "reply", sharing.build("availability", "reply", ok))
    bad: list[Any] = [
        {**ok, "note": "4111 1111 1111 1111"},
        {"free": "4111 1111 1111 1111"},
        {"free": [{"start": "4111-11-11T11:11", "end": f"{DAY}T21:00"}]},
        {"free": [{"start": f"{DAY}T18:07", "end": f"{DAY}T21:00"}]},
        {"free": [{"start": f"{DAY}T21:00", "end": f"{DAY}T18:00"}]},
        {"free": [{"start": f"{DAY}T18:00", "end": f"{DAY}T21:00", "card": "4111"}]},
        {"free": ok["free"] * 15},
        None,
    ]
    for fields in bad:
        with pytest.raises(sharing.SharingError):
            sharing.build("availability", "reply", fields)
    meeting = {"start": f"{DAY}T18:00", "duration_minutes": 60}
    sharing.build("meeting_proposal", "reply", {"answer": "accept", **meeting})
    for fields in ({"answer": "decline", "place": "x"}, {"answer": "maybe"}, {"answer": "accept", **meeting, "duration_minutes": 4111}):
        with pytest.raises(sharing.SharingError):
            sharing.build("meeting_proposal", "reply", fields)
    for name in sharing.FORMATS:
        for role in ("request", "reply"):
            sharing.build(name, role, sharing.example(name, role))  # the example an agent is given is itself valid


def test_a_place_the_contact_did_not_name_counts_as_free_text() -> None:
    meeting = {"start": f"{DAY}T18:00", "duration_minutes": 60, "place": "Cafe Luna"}
    asked = sharing.build("meeting_proposal", "request", meeting)
    reply = sharing.build("meeting_proposal", "reply", {"answer": "accept", **meeting})
    assert sharing.has_free_text(reply) and not sharing.has_free_text(reply, asked)


def test_copied_words_are_noticed() -> None:
    carol = [("rel_carol", "I am leaving my job at the bank in March, please keep it quiet")]
    assert sharing.copied_from("Carol says: i am leaving my JOB at the bank soon", carol) == "rel_carol"
    assert sharing.copied_from("The bank is open in March", carol) is None


def test_a_senders_label_can_never_allow() -> None:
    with pytest.raises(policy.RuleError):
        policy.validate_rule({"level": "account", "hooks": ["receive"], "capabilities": ["calendar.*"], "effect": "allow"})
    stored = {"id": "old", "hooks": ["receive"], "capabilities": ["calendar.*"], "effect": "allow"}  # written before this rule existed
    ctx = policy.Context(hook="receive", account_id="a", capability="calendar.read")
    assert policy.evaluate({"account": [stored]}, ctx).effect == "hold"
    assert policy.evaluate({"account": [{**stored, "effect": "deny"}]}, ctx).effect == "deny"
