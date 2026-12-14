"""Vowra demo CLI: `vowra-demo <command>`. It talks to a running server over
HTTP, exactly as real clients do.

  run                    full walkthrough, printing each step
  seed                   create Alice and Bob, connect them, print the MCP tokens
  consents               Bob's pending approvals
  approve                Bob approves every pending proposal
  questions              Bob's questions; `answer <format>` answers them
  agent-answer <format>  Bob's assistant answers its pending tasks
  events                 both calendars' events
  receipts               verify Alice's and Bob's receipts against the log

Keys and tokens for seed/approve/… are kept in .vowra/demo.json (mode 0600).
Environment: VOWRA_URL (http://127.0.0.1:8787), VOWRA_DEMO_STATE.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from vowra.authority.mandates import ANSWER_RIGHT
from vowra.crypto.keys import Ed25519KeyPair
from vowra.sdk.client import AgentClient, OwnerClient, VowraApiError
from vowra.util.clock import DAY, iso, now_utc

BASE = os.environ.get("VOWRA_URL", "http://127.0.0.1:8787")
STATE_FILE = Path(os.environ.get("VOWRA_DEMO_STATE", ".vowra/demo.json"))
RIGHTS = [("meet@1", "ask_availability"), ("meet@1", "ask_meeting_format"), ("meet@1", "propose_meeting"), ("meet@1", ANSWER_RIGHT)]
MEET_OPS = ["ask_availability", "ask_meeting_format", "propose_meeting"]


def step(n: str, text: str) -> None:
    print(f"\n\x1b[1m{n}\x1b[0m {text}")


def show(value: Any) -> None:
    print("\n".join("    " + line for line in json.dumps(value, indent=2).splitlines()))


def busy_for(day_offset: int, ranges: list[tuple[int, int]]) -> list[dict[str, str]]:
    now = now_utc()
    base = datetime(now.year, now.month, now.day, tzinfo=now.tzinfo) + day_offset * DAY
    return [{"start": iso(base + timedelta(hours=a)), "end": iso(base + timedelta(hours=b))} for a, b in ranges]


def seed() -> dict[str, Any]:
    alice = OwnerClient.register(BASE, "Alice")
    bob = OwnerClient.register(BASE, "Bob")
    a_agent = alice.create_agent("Alice's assistant (MCP)")
    b_agent = bob.create_agent("Bob's assistant (MCP)")
    a_conn, b_conn = alice.connect(a_agent["id"]), bob.connect(b_agent["id"])
    expires = now_utc() + 30 * DAY
    alice.grant_mandate(a_agent["id"], RIGHTS, expires)
    bob.grant_mandate(b_agent["id"], RIGHTS, expires)
    inv = alice.invite(["meet@1"])
    accepted = bob.accept(inv["token"])
    sees_bob = alice.contacts()[0]["pid"]
    budgets = {"availability": 24, "meeting_format": 4}
    bob.grant(contact=accepted["contact"], contract="meet@1", ops=MEET_OPS, budgets=budgets)
    alice.grant(contact=sees_bob, contract="meet@1", ops=MEET_OPS, budgets=budgets)
    bob.set_calendar([*busy_for(1, [(9, 12), (14, 15)]), *busy_for(2, [(10, 17)])])
    alice.set_calendar(busy_for(1, [(13, 14)]))
    assert alice.owner_id and bob.owner_id
    state = {
        "base": BASE,
        "alice": {"id": alice.owner_id, "seed": alice.key.seed_hex(), "agent_id": a_agent["id"], "token": a_conn["token"],
                  "sees_bob": sees_bob},
        "bob": {"id": bob.owner_id, "seed": bob.key.seed_hex(), "agent_id": b_agent["id"], "token": b_conn["token"],
                "sees_alice": accepted["contact"]},
    }  # fmt: skip
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(STATE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=2)
    return state


def load() -> dict[str, Any]:
    return dict(json.loads(STATE_FILE.read_text()))


def owner_of(s: dict[str, Any]) -> OwnerClient:
    return OwnerClient(BASE, Ed25519KeyPair.from_seed_hex(s["seed"]), s["id"])


def run() -> None:
    step("1.", "Alice and Bob register, connect their assistants, grant mandates, connect, and grant meet@1 to each other.")
    s = seed()
    alice_agent, bob_agent = AgentClient(BASE, s["alice"]["token"]), AgentClient(BASE, s["bob"]["token"])
    alice, bob = owner_of(s["alice"]), owner_of(s["bob"])
    sees_bob = s["alice"]["sees_bob"]

    step("2.", "Alice's agent: what can I ask Bob?")
    show([o["tool"] for o in alice_agent.describe(sees_bob)["ops"]])

    step("3.", "ask_availability → answered from Bob's calendar (path S), no agent involved.")
    avail = alice_agent.invoke(sees_bob, "meet@1", "ask_availability", {"window_days": 3, "duration_minutes": 60})
    show(avail)

    step("4.", "ask_meeting_format → becomes a task for Bob's agent (path A).")
    show(alice_agent.invoke(sees_bob, "meet@1", "ask_meeting_format"))
    tasks = bob_agent.tasks()
    show([t["summary"] for t in tasks])
    step("5.", "Bob's agent answers 'video' (1.58 bits ≤ auto-release limit of 2 bits).")
    show(bob_agent.answer(tasks[0]["id"], {"format": "video"}))

    step("6.", "Alice's agent proposes the first released slot.")
    slot = avail["result"]["slots"][0]
    show(alice_agent.invoke(sees_bob, "meet@1", "propose_meeting", {"slot_ref": slot["ref"], "format": "video"}))

    step("7.", "Bob sees the exact proposal and signs its digest with his key.")
    consents = bob.consents()
    show([{"text": c["text"], "digest": c["digest"]} for c in consents])
    confirmed = bob.approve(consents[0])
    who = {s["alice"]["id"]: "Alice", s["bob"]["id"]: "Bob"}
    show(
        {
            "state": confirmed["interaction"]["state"],
            "effects": [{"owner": who[e["owner_id"]], "state": e["state"]} for e in confirmed["effects"]],
        }
    )

    step("8.", "Alice's agent reads its updates (each one labelled with its integrity).")
    show([{"seq": u["seq"], "type": u["type"], "integrity": u["integrity"]} for u in alice_agent.updates()])

    step("9.", "Bob's exposure view: what Alice has learned this week.")
    show(bob.request("GET", "/v1/owner/exposure")["rows"])

    step("10.", "Both owners verify their receipts against the transparency log.")
    show({"alice": alice.verify_receipts(), "bob": bob.verify_receipts()})
    print(f"\nDone. State saved to {STATE_FILE}.")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    cmd = args[0] if args else "run"
    try:
        if cmd == "run":
            run()
            return 0
        if cmd == "seed":
            st = seed()
            print("Seeded Alice and Bob (connected, meet@1 granted both ways, calendars set).")
            print(f"\nAlice's MCP connection token:\n  {st['alice']['token']}")
            print(f"Bob's MCP connection token:\n  {st['bob']['token']}")
            print("\nAdd Alice's assistant to Claude Code:")
            print(f'  claude mcp add --transport http vowra-alice {BASE}/mcp --header "Authorization: Bearer {st["alice"]["token"]}"')
            return 0
        s = load()
        bob = owner_of(s["bob"])
        if cmd == "consents":
            show(bob.consents())
        elif cmd == "approve":
            for c in bob.consents():
                print(f"approving: {c['text']}")
                r = bob.approve(c)
                show({"state": r["interaction"]["state"], "effects": [e["state"] for e in r["effects"]]})
        elif cmd == "questions":
            show(bob.questions())
        elif cmd == "answer":
            fmt = args[1] if len(args) > 1 else "either"
            for q in bob.questions():
                show(bob.answer(q["id"], {"format": fmt}))
        elif cmd == "agent-answer":
            fmt = args[1] if len(args) > 1 else "video"
            bob_agent = AgentClient(BASE, s["bob"]["token"])
            for t in bob_agent.tasks():
                print(f"answering: {t['summary']}")
                show(bob_agent.answer(t["id"], {"format": fmt}))
        elif cmd == "receipts":
            show({"alice": owner_of(s["alice"]).verify_receipts(), "bob": bob.verify_receipts()})
        elif cmd == "events":
            show(
                {
                    "alice": owner_of(s["alice"]).request("GET", "/v1/owner/calendar/events"),
                    "bob": bob.request("GET", "/v1/owner/calendar/events"),
                }
            )
        else:
            print(f"unknown command {cmd}", file=sys.stderr)
            return 2
    except (VowraApiError, OSError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
