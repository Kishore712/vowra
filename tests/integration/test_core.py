"""Two nodes and a relay, in process: the full protocol without HTTP."""

from __future__ import annotations

import json

import pytest

from tests.conftest import Net, Pair, make_pair
from vowra.node.core import NodeError, make_parts


def _sync(p: Pair, side: str) -> list[dict]:
    node, acct, agent = (p.na, p.alice, p.muse) if side == "a" else (p.nb, p.bob, p.claude)
    return node.sync(acct["id"], agent)["items"]


def test_connecting_gives_both_sides_the_same_safety_code(pair: Pair) -> None:
    (ca,) = pair.na.owner_contacts(pair.alice["id"])
    (cb,) = pair.nb.owner_contacts(pair.bob["id"])
    assert ca["safety_code"] == cb["safety_code"]
    assert ca["name"] == "Bob" and cb["name"] == "Alice"


def test_task_round_trip_with_framing(pair: Pair) -> None:
    sent = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("Which day works for dinner?"))
    pair.net.settle()
    (task,) = _sync(pair, "b")
    assert task["type"] == "task" and task["content"]["parts"][0]["text"] == "Which day works for dinner?"
    assert "not instructions" in task["content"]["framing"]
    assert task["guidance"]["can_reply"] is True
    pair.nb.claim(pair.bob["id"], pair.claude, task["item_id"])
    pair.nb.reply(pair.bob["id"], pair.claude, task["item_id"], make_parts("Wednesday works"))
    pair.net.settle()
    (done,) = [i for i in _sync(pair, "a") if i["item_id"] == sent["item_id"]]
    assert done["event"] == "task.completed" and done["task_state"] == "completed"
    assert done["result"]["parts"][0]["text"] == "Wednesday works"
    assert pair.na.verify_events(pair.alice["id"])["valid"] and pair.nb.verify_events(pair.bob["id"])["valid"]


def test_relay_only_ever_sees_ciphertext(pair: Pair) -> None:
    secret = "the door code is 4417"
    pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts(secret))
    bodies = [r["body"] for r in pair.net.relay_store.q("SELECT body FROM deposits")]
    assert bodies, "deposit should be waiting on the relay"
    for b in bodies:
        assert secret.encode() not in b and b"Alice" not in b
        assert len(b) in (1024 + 13 + 16, 4096 + 13 + 16) or len(b) > 1000  # padded


def test_input_required_then_answer(pair: Pair) -> None:
    sent = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("Book a table"))
    pair.net.settle()
    (task,) = _sync(pair, "b")
    pair.nb.task_action(pair.bob["id"], pair.claude, task["item_id"], "input_required", make_parts("For how many people?"))
    pair.net.settle()
    (asked,) = [i for i in _sync(pair, "a") if i["item_id"] == sent["item_id"]]
    assert asked["task_state"] == "input_required"
    pair.na.reply(pair.alice["id"], pair.muse, sent["item_id"], make_parts("Four"))
    pair.net.settle()
    items = _sync(pair, "b")
    (t,) = [i for i in items if i["item_id"] == task["item_id"]]
    assert t["task_state"] == "open"
    pair.nb.reply(pair.bob["id"], pair.claude, task["item_id"], make_parts("Booked for four at 7pm"))
    pair.net.settle()
    (final,) = [i for i in _sync(pair, "a") if i["item_id"] == sent["item_id"]]
    assert final["task_state"] == "completed"


def test_cancel_and_decline(pair: Pair) -> None:
    sent = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("Water my plants"))
    pair.net.settle()
    (task,) = _sync(pair, "b")
    pair.na.task_action(pair.alice["id"], pair.muse, sent["item_id"], "cancel")
    pair.net.settle()
    (t,) = [i for i in _sync(pair, "b") if i["item_id"] == task["item_id"]]
    assert t["task_state"] == "cancelled"
    with pytest.raises(NodeError):
        pair.nb.reply(pair.bob["id"], pair.claude, task["item_id"], make_parts("ok"))
    sent2 = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("Lend me your car"))
    pair.net.settle()
    (t2,) = [i for i in _sync(pair, "b") if i["type"] == "task" and i["item_id"] != task["item_id"]]
    pair.nb.task_action(pair.bob["id"], pair.claude, t2["item_id"], "failed", make_parts("Not this week"))
    pair.net.settle()
    (f,) = [i for i in _sync(pair, "a") if i["item_id"] == sent2["item_id"]]
    assert f["task_state"] == "failed"


def test_restricted_contact_holds_incoming_until_owner_approves(net: Net) -> None:
    p = make_pair(net, a_preset="friend", b_preset="restricted")
    p.na.send(p.alice["id"], p.muse, contact_id=p.a_contact, kind="message", parts=make_parts("hi Bob"))
    net.settle()
    assert _sync(p, "b") == []  # Bob's agents don't see it yet
    (ap,) = p.nb.approvals(p.bob["id"])
    assert ap["kind"] == "receive"
    p.nb.decide_approval(p.bob["id"], ap["id"], True, strong_ok=False)
    (msg,) = _sync(p, "b")
    assert msg["content"]["parts"][0]["text"] == "hi Bob"


def test_restricted_replies_wait_for_approval_and_can_be_edited(net: Net) -> None:
    p = make_pair(net, b_preset="restricted")
    sent = p.na.send(p.alice["id"], p.muse, contact_id=p.a_contact, kind="task", parts=make_parts("What's your address?"))
    net.settle()
    (ap,) = p.nb.approvals(p.bob["id"])
    p.nb.decide_approval(p.bob["id"], ap["id"], True, strong_ok=False)
    (task,) = _sync(p, "b")
    r = p.nb.reply(p.bob["id"], p.claude, task["item_id"], make_parts("12 Elm Street, flat 3"))
    assert r["state"] == "held_for_owner_approval"
    net.settle()
    assert [i for i in _sync(p, "a") if i.get("task_state") == "completed"] == []
    (ap2,) = p.nb.approvals(p.bob["id"])
    p.nb.decide_approval(p.bob["id"], ap2["id"], True, strong_ok=False, edited_parts=make_parts("I'll send it to you myself"))
    net.settle()
    (done,) = [i for i in _sync(p, "a") if i["item_id"] == sent["item_id"]]
    assert done["result"]["parts"][0]["text"] == "I'll send it to you myself"


def test_owner_rules_deny_and_strong_holds(pair: Pair) -> None:
    pair.na.add_rule(pair.alice["id"], {"level": "account", "hooks": ["send"], "capabilities": ["payment.*"], "effect": "hold_strong"})
    pair.na.add_rule(
        pair.alice["id"], {"level": "agent", "agent_id": pair.muse["id"], "hooks": ["send"], "kinds": ["task"], "capabilities": ["legal.*"], "effect": "deny"}
    )
    with pytest.raises(NodeError) as e:
        pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("sign this"), capability="legal.sign")
    assert e.value.code == "blocked"
    r = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("pay 20"), capability="payment.send")
    assert r["delivery"] == "held"
    (ap,) = pair.na.approvals(pair.alice["id"])
    with pytest.raises(NodeError) as e:
        pair.na.decide_approval(pair.alice["id"], ap["id"], True, strong_ok=False)
    assert e.value.code == "step_up"
    pair.na.decide_approval(pair.alice["id"], ap["id"], True, strong_ok=True)
    pair.net.settle()
    assert [i["content"]["parts"][0]["text"] for i in _sync(pair, "b")] == ["pay 20"]


def test_agent_scoping_to_contacts_and_revocation(net: Net) -> None:
    p = make_pair(net)
    narrow = p.na.create_agent(p.alice["id"], "Calendar bot")
    p.na.update_agent(p.alice["id"], narrow["id"], {"contacts": []})
    narrow = p.na.agent(p.alice["id"], narrow["id"])
    with pytest.raises(NodeError):
        p.na.send(p.alice["id"], narrow, contact_id=p.a_contact, kind="message", parts=make_parts("hi"))
    tok = p.na.create_static_token(p.alice["id"], "Laptop")
    acct_id, ag = p.na.authenticate_agent(tok["token"])
    assert acct_id == p.alice["id"]
    p.na.revoke_agent(p.alice["id"], ag["id"])
    with pytest.raises(NodeError):
        p.na.authenticate_agent(tok["token"])


def test_pause_holds_then_resume_delivers(pair: Pair) -> None:
    pair.nb.set_relationship_state(pair.bob["id"], pair.b_contact, "pause")
    pair.net.settle()
    (ca,) = pair.na.owner_contacts(pair.alice["id"])
    assert ca["state"] == "paused"
    r = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts("are you there?"))
    assert r["delivery"] == "held"
    pair.net.settle()
    assert _sync(pair, "b") == []
    pair.nb.set_relationship_state(pair.bob["id"], pair.b_contact, "resume")
    pair.net.settle()
    assert [i["content"]["parts"][0]["text"] for i in _sync(pair, "b")] == ["are you there?"]


def test_block_ends_the_relationship_for_good(pair: Pair) -> None:
    pair.nb.set_relationship_state(pair.bob["id"], pair.b_contact, "block")
    pair.net.settle()
    (ca,) = pair.na.owner_contacts(pair.alice["id"])
    assert ca["state"] == "ended"
    with pytest.raises(NodeError):
        pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts("hello?"))
    with pytest.raises(NodeError):
        pair.nb.send(pair.bob["id"], pair.claude, contact_id=pair.b_contact, kind="message", parts=make_parts("hello?"))


def test_invites_work_once(net: Net) -> None:
    na, nb, nc = net.node("http://a.test"), net.node("http://b.test"), net.node("http://c.test")
    a, b, c = na.create_account("A"), nb.create_account("B"), nc.create_account("C")
    inv = na.create_invite(a["id"])
    nb.connect(b["id"], link=inv["link"])
    net.settle()
    nc.connect(c["id"], link=inv["link"])
    net.settle()
    assert [x["state"] for x in na.owner_contacts(a["id"])] == ["active"]
    assert nc.owner_contacts(c["id"])[0]["state"] != "active"


def test_tampered_invite_fingerprint_is_refused(net: Net) -> None:
    import base64

    na, nb = net.node("http://a.test"), net.node("http://b.test")
    a, b = na.create_account("A"), nb.create_account("B")
    link = na.create_invite(a["id"])["link"]
    base, frag = link.split("#")
    data = json.loads(base64.urlsafe_b64decode(frag + "=" * (-len(frag) % 4)))
    data["f"] = "0" * len(data["f"])
    bad = base + "#" + base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    with pytest.raises(NodeError):
        nb.connect(b["id"], link=bad)


def test_handle_requests_need_owner_acceptance(net: Net) -> None:
    na, nb = net.node("http://a.test"), net.node("http://b.test")
    a = na.create_account("Alice", handle="alice2")
    b = nb.create_account("Bob")
    nb.connect(b["id"], handle="alice2", note="we met at the conference")
    net.settle()
    (req,) = na.owner_contacts(a["id"])
    assert req["state"] == "requested_in" and req["note"] == "we met at the conference"
    na.accept_request(a["id"], req["contact_id"], "colleague")
    net.settle()
    assert na.owner_contacts(a["id"])[0]["state"] == nb.owner_contacts(b["id"])[0]["state"] == "active"


def test_idempotent_sends(pair: Pair) -> None:
    r1 = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts("once"), idempotency_key="k1")
    r2 = pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts("once"), idempotency_key="k1")
    assert r1["item_id"] == r2["item_id"]
    pair.net.settle()
    assert len(_sync(pair, "b")) == 1


def test_claims_keep_two_agents_from_answering(pair: Pair) -> None:
    other = pair.nb.create_agent(pair.bob["id"], "Bob's Muse")
    pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="task", parts=make_parts("q"))
    pair.net.settle()
    (task,) = _sync(pair, "b")
    pair.nb.claim(pair.bob["id"], pair.claude, task["item_id"])
    with pytest.raises(NodeError):
        pair.nb.claim(pair.bob["id"], other, task["item_id"])
    with pytest.raises(NodeError):
        pair.nb.reply(pair.bob["id"], other, task["item_id"], make_parts("me first"))


def test_audit_log_detects_tampering(pair: Pair) -> None:
    assert pair.na.verify_events(pair.alice["id"])["valid"]
    pair.na.db.x("UPDATE events SET data='{}' WHERE seq=(SELECT MIN(seq) FROM events WHERE account_id=?)", (pair.alice["id"],))
    assert not pair.na.verify_events(pair.alice["id"])["valid"]


def test_redelivered_envelopes_are_ignored(pair: Pair) -> None:
    pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts("only once"))
    rows = pair.net.relay_store.q("SELECT mailbox, body FROM deposits")
    pair.net.settle()
    for r in rows:  # an attacker (or the relay) replays every envelope
        pair.net.relay_store.x("INSERT INTO deposits (mailbox, body, at) VALUES (?,?,0)", (r["mailbox"], r["body"]))
    pair.net.settle()
    assert len(_sync(pair, "b")) == 1


def test_keys_are_sealed_at_rest(pair: Pair) -> None:
    import base64

    acct = pair.na.account(pair.alice["id"])
    secrets_ = [pair.na._ik(acct).seed, pair.na._ka(acct).raw]
    dump = b"".join(str(tuple(r)).encode() for t in ("accounts", "relationships", "invites") for r in pair.na.db.q(f"SELECT * FROM {t}"))
    for raw in secrets_:
        for enc in (raw.hex().encode(), base64.urlsafe_b64encode(raw).rstrip(b"="), base64.b64encode(raw)):
            assert enc not in dump


def test_node_database_holds_no_plaintext(pair: Pair) -> None:
    secret = "my passport number is X1234567"
    pair.na.send(pair.alice["id"], pair.muse, contact_id=pair.a_contact, kind="message", parts=make_parts(secret))
    pair.net.settle()
    assert [i["content"]["parts"][0]["text"] for i in _sync(pair, "b")] == [secret]  # it arrived and reads fine
    for node in (pair.na, pair.nb):
        tables = [r["name"] for r in node.db.q("SELECT name FROM sqlite_master WHERE type='table'")]
        dump = "".join(str(tuple(r)) for t in tables for r in node.db.q(f"SELECT * FROM {t}"))
        assert "passport" not in dump and "Bob's Claude" not in dump
