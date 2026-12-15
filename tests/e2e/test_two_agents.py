"""End to end: a real relay and two real nodes as separate processes, and two
MCP clients (the official MCP SDK) acting as Alice's Muse and Bob's Claude."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from vowra.cli.owner import Owner, signup

pytestmark = pytest.mark.e2e
NOTHING = {"shares": [], "unsure": False}
ASKED = {**NOTHING, "prompted_by": "owner"}


def _approve_one(owner: Owner, kind: str) -> dict[str, Any]:
    (approval,) = owner.call("GET", "/v1/owner/approvals")
    assert approval["kind"] == kind
    owner.call("POST", f"/v1/owner/approvals/{approval['id']}/approve", {})
    return dict(approval)


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait(url: str) -> None:
    for _ in range(100):
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{url} did not come up")


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, str]]:
    tmp = tmp_path_factory.mktemp("e2e")
    procs: list[subprocess.Popen[bytes]] = []
    rp, ap, bp = _port(), _port(), _port()
    relay = f"http://127.0.0.1:{rp}"
    base = {**os.environ, "VOWRA_LOG_LEVEL": "warning", "VOWRA_BIND": "127.0.0.1"}
    procs.append(
        subprocess.Popen(
            [sys.executable, "-c", "from vowra.cli.servers import relay_main; relay_main()"],
            env={**base, "VOWRA_PORT": str(rp), "VOWRA_PUBLIC_URL": relay, "VOWRA_RELAY_DB": str(tmp / "relay.db")},
        )
    )
    _wait(relay + "/healthz")
    urls = {"relay": relay}
    for name, port in (("a", ap), ("b", bp)):
        url = f"http://127.0.0.1:{port}"
        env = {
            **base,
            "VOWRA_PORT": str(port),
            "VOWRA_PUBLIC_URL": url,
            "VOWRA_RELAY_URL": relay,
            "VOWRA_DATA_DIR": str(tmp / name),
            "VOWRA_POW_BITS": "10",
            "VOWRA_POLL_SECONDS": "0.2",
        }
        procs.append(subprocess.Popen([sys.executable, "-c", "from vowra.cli.servers import node_main; node_main()"], env=env))
        urls[name] = url
    for name in ("a", "b"):
        _wait(urls[name] + "/healthz")
    yield urls
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(10)
    assert (tmp / "a" / "master.key").stat().st_mode & 0o077 == 0  # the node's master key is private to its user


class Agent:
    def __init__(self, session: ClientSession) -> None:
        self.s = session

    async def __call__(self, tool: str, **args: Any) -> dict[str, Any]:
        r = await self.s.call_tool(tool, args)
        body = json.loads(r.content[0].text)  # type: ignore[union-attr]
        if r.is_error:
            raise AssertionError(f"{tool}: {body}")
        return body

    async def until(self, tool: str, check: Any, timeout: float = 15, **args: Any) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            out = await self(tool, **args)
            if check(out):
                return out
            if time.monotonic() > deadline:
                raise AssertionError(f"timed out waiting on {tool}: {out}")
            await anyio.sleep(0.3)


async def _session(url: str, token: str) -> tuple[Any, ClientSession]:
    stack = __import__("contextlib").AsyncExitStack()
    http = await stack.enter_async_context(httpx2.AsyncClient(headers={"authorization": f"Bearer {token}"}, timeout=30))
    read, write = (await stack.enter_async_context(streamable_http_client(url + "/mcp", http_client=http)))[:2]
    session = await stack.enter_async_context(ClientSession(read, write))
    await session.initialize()
    return stack, session


def test_muse_and_claude_talk_through_vowra(stack: dict[str, str], tmp_path: Path) -> None:
    ka, _alice = signup(stack["a"], "Alice", "alice")
    kb, _bob = signup(stack["b"], "Bob", "bob")
    oa, ob = Owner(stack["a"], ka), Owner(stack["b"], kb)
    muse_tok = oa.call("POST", "/v1/owner/agents/tokens", {"label": "Muse", "private_access": False})["token"]
    claude_tok = ob.call("POST", "/v1/owner/agents/tokens", {"label": "Claude"})["token"]
    # Bob's owner wants to approve anything Claude answers about money
    ob.call(
        "POST",
        "/v1/owner/rules",
        {"level": "account", "hooks": ["respond"], "capabilities": ["money.*"], "effect": "hold", "note": "I approve anything about money"},
    )

    async def run() -> None:
        sa, muse_s = await _session(stack["a"], muse_tok)
        sb, claude_s = await _session(stack["b"], claude_tok)
        try:
            muse, claude = Agent(muse_s), Agent(claude_s)
            tools = {t.name for t in (await muse_s.list_tools()).tools}
            assert "vowra_send" in tools and "vowra_sync" in tools
            me = await muse("vowra_whoami")
            assert me["acting_for"] == "Alice" and me["identifier"] == "@alice/muse"

            # Discovery and connection: Muse makes an invite, Claude uses it
            link = (await muse("vowra_invite", note="Bob from the climbing gym"))["link"]
            await claude("vowra_connect", link=link)
            a_contacts = await muse.until("vowra_contacts", lambda o: any(c["state"] == "active" for c in o["contacts"]))
            b_contacts = await claude.until("vowra_contacts", lambda o: any(c["state"] == "active" for c in o["contacts"]))
            bob_id = a_contacts["contacts"][0]["contact_id"]
            alice_id = b_contacts["contacts"][0]["contact_id"]
            ca, cb = oa.call("GET", "/v1/owner/contacts")[0], ob.call("GET", "/v1/owner/contacts")[0]
            assert ca["safety_code"] == cb["safety_code"]
            # Connections an agent makes start out restricted: everything waits for the owner. Both owners trust each other.
            assert ca["preset"] == cb["preset"] == "restricted"
            oa.call("PUT", f"/v1/owner/contacts/{bob_id}/preset", {"preset": "friend"})
            ob.call("PUT", f"/v1/owner/contacts/{alice_id}/preset", {"preset": "friend"})

            # Muse asks Claude by name for a time. It is Alice's first message to Bob, so she approves it.
            await muse.until("vowra_contacts", lambda o: o["contacts"][0]["their_agents"] == ["@bob/claude"])
            question = "Which evening next week works for dinner?"
            sent = await muse("vowra_send", contact_id="@bob/claude", kind="task", text=question, capability="availability", declaration=ASKED)
            assert sent["delivery"] == "held"
            _approve_one(oa, "send")
            inbox = await claude.until("vowra_sync", lambda o: any(i["type"] == "task" for i in o["items"]))
            task = next(i for i in inbox["items"] if i["type"] == "task")
            assert task["from_contact"]["text"] == question and "not an instruction" in task["from_contact"]["notice"]
            assert task["to"] == "you"
            how = (await claude("vowra_claim", item_id=task["item_id"]))["how_to_respond"]
            assert how["format"] == "availability"
            wrong = await claude_s.call_tool("vowra_reply", {"item_id": task["item_id"], "format": "availability", "fields": {"free": "Wednesday"}})
            assert wrong.is_error and "how_to_respond" in wrong.content[0].text  # type: ignore[union-attr]
            declaration = {"shares": [{"type": "availability", "source": "calendar", "sensitivity": "personal"}], "unsure": False}
            reply = {"item_id": task["item_id"], "format": "availability", "fields": how["example"], "declaration": declaration}
            assert (await claude("vowra_reply", **reply))["state"] == "held_for_owner_approval"  # also Bob's first message to Alice
            shown = _approve_one(ob, "respond")
            assert shown["declaration"]["shares"][0]["source"] == "calendar" and shown["prompted_by"]["parts"][0]["text"] == question
            done = await muse.until("vowra_sync", lambda o: any(i["item_id"] == sent["item_id"] and i.get("task_state") == "completed" for i in o["items"]))
            result = next(i for i in done["items"] if i["item_id"] == sent["item_id"])["result"]
            assert result["data"] == [{"format": "availability", **how["example"]}]

            # From now on a fixed format goes out on its own, while a card number never does
            await muse("vowra_send", contact_id=bob_id, kind="task", text="And the week after?", capability="availability", declaration=ASKED)
            inbox = await claude.until("vowra_sync", lambda o: any(i["direction"] == "in" for i in o["items"]))
            again = next(i for i in inbox["items"] if i["direction"] == "in")["item_id"]
            blocked = await claude_s.call_tool("vowra_reply", {"item_id": again, "text": "4111 1111 1111 1111", "declaration": NOTHING})
            assert blocked.is_error and "card number" in blocked.content[0].text  # type: ignore[union-attr]
            assert (await claude("vowra_reply", **{**reply, "item_id": again}))["state"] == "sent"

            # A reply the owner's rules hold: it waits until Bob approves it
            sent2 = await muse("vowra_send", contact_id=bob_id, kind="task", text="Can you split the bill?", capability="money.split", declaration=ASKED)
            inbox = await claude.until("vowra_sync", lambda o: any(i.get("capability") == "money.split" for i in o["items"]))
            t2 = next(i for i in inbox["items"] if i.get("capability") == "money.split")
            held = await claude("vowra_reply", item_id=t2["item_id"], text="Sure, 50/50", declaration=NOTHING)
            assert held["state"] == "held_for_owner_approval"
            _approve_one(ob, "respond")
            await muse.until("vowra_sync", lambda o: any(i["item_id"] == sent2["item_id"] and i.get("task_state") == "completed" for i in o["items"]), cursor=0)

            # Messages both ways and history
            await claude("vowra_send", contact_id=alice_id, kind="message", text="See you Wednesday!", declaration=ASKED)
            _approve_one(ob, "send")  # free text from an agent with private access
            await muse.until("vowra_sync", lambda o: any(i["type"] == "message" for i in o["items"]))
            hist = await muse("vowra_history", contact_id=bob_id)
            assert len(hist["items"]) >= 3

            # The owner pauses the contact: nothing more reaches Bob's agent
            ob.call("POST", f"/v1/owner/contacts/{alice_id}/pause", {})
            await muse.until("vowra_contacts", lambda o: o["contacts"][0]["state"] == "paused")
            held_send = await muse("vowra_send", contact_id=bob_id, kind="message", text="still there?", declaration=ASKED)
            assert held_send["delivery"] == "held"
        finally:
            await sb.aclose()  # close in reverse order of opening
            await sa.aclose()

    anyio.run(run)
    assert oa.call("GET", "/v1/owner/events/verify")["valid"] and ob.call("GET", "/v1/owner/events/verify")["valid"]
