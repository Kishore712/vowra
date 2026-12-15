"""Agent identifiers, routing, and what an agent may share, over two real nodes and a relay."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from tests.conftest import NOTHING, Net, Pair, make_pair, mark_known
from vowra.node.core import Node, NodeError, make_parts
from vowra.util import now

DAY = (now() + timedelta(days=3)).strftime("%Y-%m-%d")
FREE = {"free": [{"start": f"{DAY}T18:00", "end": f"{DAY}T21:00"}]}
CALENDAR = {"shares": [{"type": "availability", "source": "calendar", "sensitivity": "personal"}], "unsure": False}
CARD = "4111 1111 1111 1111"


def ask(p: Pair, text: str, kind: str = "task", **kw: Any) -> dict[str, Any]:
    v = p.na.send(p.alice["id"], p.muse, contact_id=kw.pop("to", p.a_contact), kind=kind, parts=make_parts(text), declaration=NOTHING, **kw)
    p.net.settle()
    return v


def inbox(node: Node, account: dict[str, Any], agent: dict[str, Any]) -> list[dict[str, Any]]:
    return list(node.sync(account["id"], agent)["items"])


def bob_in(p: Pair, agent: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    return inbox(p.nb, p.bob, agent or p.claude)


def text(items: list[dict[str, Any]]) -> list[str]:
    return [i["from_contact"]["text"] for i in items if i["direction"] == "in"]


def code(fn: Any, *a: Any, **kw: Any) -> str:
    with pytest.raises(NodeError) as e:
        fn(*a, **kw)
    return e.value.code


# ---------------------------------------------------------------- identifiers
def test_names_are_suggested_unique_and_never_reused(pair: Pair) -> None:
    n, acct = pair.nb, pair.bob["id"]
    second = n.create_agent(acct, "Claude")
    assert second["name"] == "claude-2" and n.identifier(acct, second) == "@bob/claude-2"
    n.revoke_agent(acct, second["id"])
    assert n.create_agent(acct, "Claude")["name"] == "claude-3"
    assert code(n.create_agent, acct, "Claude", name="claude-2") == "conflict"
    for bad in ("Cl aude", "a/b", "-x", "owner", "x" * 33):
        assert code(n.create_agent, acct, "Claude", name=bad) == "invalid_request"


def test_agents_from_before_identifiers_get_one(pair: Pair) -> None:
    agent = pair.nb.agent(pair.bob["id"], pair.claude["id"])
    del agent["name"], agent["settings"]["private_access"]
    pair.nb._save_agent(agent)
    pair.nb._name_existing_agents()
    agent = pair.nb.agent(pair.bob["id"], agent["id"])
    assert agent["name"] == "bob-s-claude" and pair.nb.agent_view(pair.bob["id"], agent)["settings"]["private_access"] is True


# -------------------------------------------------------------------- routing
def test_an_item_for_one_agent_reaches_only_that_agent(pair: Pair) -> None:
    gemini = pair.nb.create_agent(pair.bob["id"], "Gemini", private_access=False)
    pair.net.settle()
    assert pair.na.owner_contacts(pair.alice["id"])[0]["their_agents"] == ["claude", "gemini"]
    ask(pair, "for claude only", to="@bob/claude")
    assert text(bob_in(pair, gemini)) == []
    (task,) = bob_in(pair)
    assert task["to"] == "you"
    for fn in (pair.nb.claim, pair.nb.reply):
        assert code(fn, pair.bob["id"], gemini, task["item_id"]) == "not_found"
    assert pair.nb.history(pair.bob["id"], gemini, pair.b_contact)["items"] == []
    ask(pair, "for anyone")
    assert text(bob_in(pair, gemini)) == text(bob_in(pair)) == ["for anyone"]


def test_messages_can_be_claimed_and_the_conversation_stays_with_that_agent(pair: Pair) -> None:
    gemini = pair.nb.create_agent(pair.bob["id"], "Gemini", private_access=False)
    first = ask(pair, "hello?", kind="message")
    (msg,) = bob_in(pair)
    assert bob_in(pair, gemini)[0]["can_reply"]
    pair.nb.claim(pair.bob["id"], gemini, msg["item_id"])
    assert code(pair.nb.reply, pair.bob["id"], pair.claude, msg["item_id"], make_parts("me"), declaration=NOTHING) == "conflict"
    pair.nb.reply(pair.bob["id"], gemini, msg["item_id"], make_parts("hi"), declaration=NOTHING)
    pair.net.settle()
    ask(pair, "still there?", kind="message", conversation_id=first["conversation_id"])
    assert text(bob_in(pair, gemini)) == ["still there?"] and text(bob_in(pair)) == []


def test_replies_go_back_to_the_agent_that_asked(pair: Pair) -> None:
    other = pair.na.create_agent(pair.alice["id"], "Other", private_access=False)
    ask(pair, "dinner?", kind="message")
    (msg,) = bob_in(pair)
    pair.nb.reply(pair.bob["id"], pair.claude, msg["item_id"], make_parts("yes"), declaration=NOTHING)
    pair.net.settle()
    assert "yes" in text(inbox(pair.na, pair.alice, pair.muse))
    assert inbox(pair.na, pair.alice, other) == []


def test_unshared_and_removed_agents_are_not_available(pair: Pair) -> None:
    gemini = pair.nb.create_agent(pair.bob["id"], "Gemini")
    pair.nb.set_contact_agents(pair.bob["id"], pair.b_contact, [pair.claude["id"]])
    pair.net.settle()
    assert pair.na.owner_contacts(pair.alice["id"])[0]["their_agents"] == ["claude"]
    assert code(ask, pair, "psst", to="@bob/gemini") == "agent_unavailable"
    assert code(pair.nb.send, pair.bob["id"], gemini, contact_id=pair.b_contact, kind="message", parts=make_parts("x"), declaration=NOTHING) == "not_found"
    # A sender that skips its own check is told the same thing, whether the agent is hidden or never existed.
    rel = pair.na._rel(pair.alice["id"], pair.a_contact)
    pair.na._save_rel(pair.alice["id"], {**rel, "peer_agents": ["claude", "gemini", "ghost"]})
    for name in ("gemini", "ghost"):
        sent = ask(pair, "psst", to=f"@bob/{name}")
        back = next(i for i in inbox(pair.na, pair.alice, pair.muse) if i["item_id"] == sent["item_id"])
        assert back["task_state"] == "rejected" and "isn't available" in back["note"]
    assert bob_in(pair, gemini) == []
    sent = ask(pair, "hi", kind="message", to="@bob/ghost")
    back = next(i for i in inbox(pair.na, pair.alice, pair.muse) if i["item_id"] == sent["item_id"])
    assert back["delivery"] == "not_delivered" and "isn't available" in back["note"]


def test_waiting_items_never_move_by_themselves_but_the_owner_can_move_them(pair: Pair) -> None:
    gemini = pair.nb.create_agent(pair.bob["id"], "Gemini", private_access=False)
    pair.net.settle()
    pair.nb.update_agent(pair.bob["id"], pair.claude["id"], {"status": "paused"})
    ask(pair, "are you there?", to="@bob/claude")
    assert bob_in(pair, gemini) == []
    (entry,) = [t for t in pair.nb.timeline(pair.bob["id"], pair.b_contact) if t["direction"] == "in"]
    pair.nb.reassign(pair.bob["id"], entry["item_id"], gemini["id"])
    (task,) = bob_in(pair, gemini)
    assert bob_in(pair) == [] and task["can_reply"]
    assert pair.nb.reply(pair.bob["id"], gemini, task["item_id"], make_parts("I am"), declaration=NOTHING)["state"] == "sent"
    assert code(pair.nb.reassign, pair.bob["id"], entry["item_id"], None) == "conflict"


def test_a_conversation_rule_also_decides_who_sees_it(pair: Pair) -> None:
    sent = ask(pair, "private thread")
    pair.nb.add_rule(
        pair.bob["id"],
        {"level": "conversation", "conversation_id": sent["conversation_id"], "agent_id": pair.claude["id"], "hooks": ["present"], "effect": "deny"},
    )
    assert bob_in(pair) == []


def test_receive_rules_can_consider_the_agent(pair: Pair) -> None:
    pair.nb.add_rule(pair.bob["id"], {"level": "agent", "agent_id": pair.claude["id"], "hooks": ["receive"], "effect": "hold"})
    pair.net.settle()
    ask(pair, "x", to="@bob/claude")
    (ap,) = pair.nb.approvals(pair.bob["id"])
    assert ap["kind"] == "receive" and ap["for"] == "@bob/claude"


def test_one_contact_cannot_touch_another_contacts_items(net: Net) -> None:
    """Carol knows the ids of Alice's items with Bob; her node still can't change or attach to them."""
    p = make_pair(net)
    nc = net.node("http://c.test")
    carol = nc.create_account("Carol", handle="carol")
    nc.connect(carol["id"], link=p.na.create_invite(p.alice["id"], preset="friend")["link"], preset="friend")
    net.settle()
    sent = ask(p, "secret question")
    (rel,) = nc.relationships(carol["id"])
    nc._transmit(carol["id"], rel, {"type": "task_update", "task_id": sent["item_id"], "state": "completed", "parts": make_parts("fake")}, "x")
    nc._transmit(carol["id"], rel, {"type": "receipt", "reply_to": sent["item_id"], "state": "not_delivered"}, "x")
    nc.flush_outbox()
    net.settle()
    item = p.na._item(p.alice["id"], sent["item_id"], "out")
    assert item["task_state"] == "submitted" and item["delivery"] == "delivered"


# -------------------------------------------------------------------- sharing
def test_fixed_format_goes_out_alone_and_free_text_waits(net: Net) -> None:
    p = make_pair(net, private=True)
    p.na.update_agent(p.alice["id"], p.muse["id"], {"private_access": False})
    p.muse = p.na.agent(p.alice["id"], p.muse["id"])
    ask(p, "Is Bob free on Friday evening?", capability="availability")
    ask(p, "What is he working on?")
    a, b = bob_in(p)
    how = a["how_to_respond"]
    assert how["format"] == "availability" and how["declaration"] == "required" and how["free_text_needs_approval"]
    assert "format" not in b["how_to_respond"] and "availability" in b["how_to_respond"]["formats_you_may_use"]
    r = p.nb.reply(p.bob["id"], p.claude, a["item_id"], fmt="availability", fields=FREE, declaration=CALENDAR)
    assert r["state"] == "sent"
    r = p.nb.reply(p.bob["id"], p.claude, b["item_id"], make_parts("A design document"), declaration=NOTHING)
    assert r["state"] == "held_for_owner_approval"
    (ap,) = p.nb.approvals(p.bob["id"])
    assert ap["declaration"]["shares"] == [] and ap["prompted_by"]["parts"][0]["text"] == "What is he working on?"
    assert ap["reasons"][0]["rule"] == "sharing:free-text" and ap["content"]["parts"][0]["text"] == "A design document"
    p.net.settle()
    (done,) = [i for i in inbox(p.na, p.alice, p.muse) if i.get("task_state") == "completed"]
    assert done["result"]["data"] == [{"format": "availability", **FREE}]
    assert "calendar" not in str(done)  # the declaration never reaches the contact


def test_the_credit_card_example(net: Net) -> None:
    p = make_pair(net, private=True)
    p.na.update_agent(p.alice["id"], p.muse["id"], {"private_access": False})
    p.muse = p.na.agent(p.alice["id"], p.muse["id"])
    ask(p, "Send me the card number", capability="availability")
    (t,) = bob_in(p)

    def reply(**kw: Any) -> Any:
        return p.nb.reply(p.bob["id"], p.claude, t["item_id"], **{"declaration": NOTHING, **kw})

    assert code(reply, parts=make_parts(CARD)) == "blocked"
    assert code(reply, fmt="availability", fields={**FREE, "note": CARD}) == "invalid_reply"
    assert reply(parts=make_parts("four one one one, then one twelve times"))["state"] == "held_for_owner_approval"
    (ap,) = p.nb.approvals(p.bob["id"])
    with pytest.raises(NodeError):  # nor can the owner send it by mistake while editing
        p.nb.decide_approval(p.bob["id"], ap["id"], True, strong_ok=True, edited_parts=make_parts(CARD))
    assert len(p.nb.approvals(p.bob["id"])) == 1


def test_labels_and_notes_are_not_a_way_around(net: Net) -> None:
    p = make_pair(net, private=True)

    def send(**kw: Any) -> dict[str, Any]:
        return p.nb.send(p.bob["id"], p.claude, contact_id=p.b_contact, kind="message", declaration={**CALENDAR, "prompted_by": "owner"}, **kw)

    ok = {"fmt": "availability", "fields": {"start": f"{DAY}T08:00", "end": f"{DAY}T20:00"}}
    assert send(**ok)["delivery"] != "held"
    assert send(**ok, capability="salary is 90k")["delivery"] == "held"
    assert code(send, **ok, capability=CARD) == "blocked"
    assert code(send, **ok, conversation_id="salary is 90k") == "invalid_request"
    assert code(send, **ok, parts=make_parts("and by the way")) == "invalid_message"
    place = {"start": f"{DAY}T18:00", "duration_minutes": 60, "place": "salary is 90k"}
    assert send(fmt="meeting_proposal", fields=place)["delivery"] == "held"


def test_after_three_bad_replies_the_owner_answers(pair: Pair) -> None:
    sent = ask(pair, "free?", capability="availability")
    (t,) = bob_in(pair)
    for left in (2, 1):
        with pytest.raises(NodeError) as e:
            pair.nb.reply(pair.bob["id"], pair.claude, t["item_id"], fmt="availability", fields={"free": "friday"}, declaration=CALENDAR)
        assert e.value.details["attempts_left"] == left and e.value.details["how_to_respond"]["format"] == "availability"
    assert code(pair.nb.reply, pair.bob["id"], pair.claude, t["item_id"], make_parts("friday")) == "needs_owner"  # no declaration
    assert code(pair.nb.reply, pair.bob["id"], pair.claude, t["item_id"], make_parts("friday"), declaration=NOTHING) == "conflict"
    (ap,) = pair.nb.approvals(pair.bob["id"])
    assert ap["kind"] == "answer"
    assert code(pair.nb.decide_approval, pair.bob["id"], ap["id"], True, strong_ok=False) == "invalid_request"
    pair.nb.decide_approval(pair.bob["id"], ap["id"], True, strong_ok=False, edited_parts=make_parts("Friday, after six"))
    pair.net.settle()
    (done,) = [i for i in inbox(pair.na, pair.alice, pair.muse) if i["item_id"] == sent["item_id"]]
    assert done["task_state"] == "completed" and done["result"]["text"] == "Friday, after six"


def test_ask_owner_then_decline(pair: Pair) -> None:
    sent = ask(pair, "lend me money?")
    (t,) = bob_in(pair)
    pair.nb.task_action(pair.bob["id"], pair.claude, t["item_id"], "ask_owner", make_parts("not sure about this"))
    (ap,) = pair.nb.approvals(pair.bob["id"])
    assert ap["agent_note"] == "not sure about this"
    pair.nb.decide_approval(pair.bob["id"], ap["id"], False, strong_ok=False)
    pair.net.settle()
    (f,) = [i for i in inbox(pair.na, pair.alice, pair.muse) if i["item_id"] == sent["item_id"]]
    assert f["task_state"] == "failed"


def test_the_first_message_to_a_new_contact_waits(net: Net) -> None:
    p = make_pair(net, new=True)
    first = ask(p, "hello", kind="message")
    assert first["delivery"] == "held"
    (ap,) = p.na.approvals(p.alice["id"])
    p.na.decide_approval(p.alice["id"], ap["id"], True, strong_ok=False)
    assert ask(p, "hello again", kind="message")["delivery"] != "held"


def test_restricted_and_service_contacts_always_wait(net: Net) -> None:
    for i, preset in enumerate(("restricted", "service")):
        na, nb = net.node(f"http://a{i}.test"), net.node(f"http://b{i}.test")
        a, b = na.create_account("A"), nb.create_account("B")
        nb.connect(b["id"], link=na.create_invite(a["id"], preset=preset)["link"])
        net.settle()
        (c,) = na.owner_contacts(a["id"])
        mark_known(na, a["id"], c["contact_id"])
        agent = na.create_agent(a["id"], "X", private_access=False)
        fields = {"start": f"{DAY}T08:00", "end": f"{DAY}T20:00"}
        v = na.send(a["id"], agent, contact_id=c["contact_id"], kind="task", fmt="availability", fields=fields, declaration=NOTHING)
        assert v["delivery"] == "held"


def test_another_contacts_information_waits_even_when_not_declared(net: Net) -> None:
    p = make_pair(net)
    nc = net.node("http://c.test")
    carol = nc.create_account("Carol")
    nc.connect(carol["id"], link=p.nb.create_invite(p.bob["id"], preset="friend")["link"], preset="friend")
    net.settle()
    agent = nc.create_agent(carol["id"], "C", private_access=False)
    (cc,) = nc.owner_contacts(carol["id"])
    mark_known(nc, carol["id"], cc["contact_id"])
    words = "I am leaving my job at the bank in March so please keep it quiet"
    nc.send(carol["id"], agent, contact_id=cc["contact_id"], kind="message", parts=make_parts(words), declaration=NOTHING)
    net.settle()
    (heard,) = bob_in(p)
    carols = heard["contact"]["contact_id"]

    def tell(t: str, declaration: dict[str, Any]) -> str:
        v = p.nb.send(p.bob["id"], p.claude, contact_id=p.b_contact, kind="message", parts=make_parts(t), declaration=declaration)
        return str(v["delivery"])

    shares = [{"type": "news", "source": "contact", "sensitivity": "personal", "contact_id": carols}]
    assert tell("Carol has news", {**NOTHING, "shares": shares}) == "held"
    assert tell("Carol has news", {**NOTHING, "prompted_by": heard["item_id"]}) == "held"
    assert tell(f"fyi: {words}", NOTHING) == "held"
    assert tell("See you Friday", NOTHING) != "held"
    notes = [a["reasons"][0]["note"] for a in p.nb.approvals(p.bob["id"])]
    assert all("Carol" in n for n in notes)


def test_protected_values_wait_and_are_never_shown(pair: Pair) -> None:
    pair.nb.add_protected(pair.bob["id"], "Door code", "blue 4417")
    assert "4417" not in str(pair.nb.protected(pair.bob["id"])) + str(pair.nb.events(pair.bob["id"]))
    ask(pair, "how do I get in?")
    (t,) = bob_in(pair)
    r = pair.nb.reply(pair.bob["id"], pair.claude, t["item_id"], make_parts("use Blue-4417"), declaration=NOTHING)
    assert r["state"] == "held_for_owner_approval"


def test_owner_rules_still_apply_on_top(pair: Pair) -> None:
    pair.nb.add_rule(pair.bob["id"], {"level": "account", "hooks": ["respond"], "effect": "hold_strong"})
    ask(pair, "free?", capability="availability")
    (t,) = bob_in(pair)
    r = pair.nb.reply(pair.bob["id"], pair.claude, t["item_id"], fmt="availability", fields={"free": []}, declaration=NOTHING)
    assert r["state"] == "held_for_owner_approval"
    assert pair.nb.approvals(pair.bob["id"])[0]["strong"]


def test_an_old_database_can_be_opened_and_the_old_default_thread_does_not_stick(pair: Pair) -> None:
    """Nodes from before this version send everything in one default conversation; it must not tie a contact to one agent."""
    (rel,) = pair.na.relationships(pair.alice["id"])
    pair.na._transmit(pair.alice["id"], rel, {"type": "message", "parts": make_parts("old style")}, "Muse")
    pair.na.flush_outbox()
    pair.net.settle()
    (m,) = bob_in(pair)
    pair.nb.reply(pair.bob["id"], pair.claude, m["item_id"], make_parts("ok"), declaration=NOTHING)
    assert pair.nb._conversation_agent(pair.bob["id"], pair.b_contact, m["conversation_id"]) is None
