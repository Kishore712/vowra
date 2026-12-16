"""`vowra`: the owner CLI. It holds an owner signing key locally and signs
every request to the node.

Examples:
  vowra init --node http://localhost:8791 --name Alice --handle alice
  vowra invite --preset friend
  vowra connect 'http://localhost:8790/i#...'
  vowra contacts
  vowra approvals ; vowra approve <id>
  vowra approve <id> --text "my own answer"
  vowra token "Home agent" --name home --no-private-access
  vowra share <contact_id> home claude      # the agents this contact can reach
  vowra reassign <item_id> claude
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

import httpx

from vowra.crypto.keys import SigningKey, sign_object
from vowra.util import b64d, b64e, iso, now, sha256


def _profile_path(name: str) -> Path:
    return Path(os.environ.get("VOWRA_HOME", Path.home() / ".vowra")) / f"{name}.json"


def _load(name: str) -> dict[str, Any]:
    p = _profile_path(name)
    if not p.exists():
        sys.exit(f"no profile {name!r}; run `vowra init` first")
    data: dict[str, Any] = json.loads(p.read_text())
    return data


class Owner:
    def __init__(self, node_url: str, key: SigningKey, client: httpx.Client | None = None) -> None:
        self.node_url, self.key = node_url.rstrip("/"), key
        self.http = client or httpx.Client(base_url=self.node_url, timeout=20)

    def call(self, method: str, path: str, body: Any = None) -> Any:
        raw = b"" if body is None else json.dumps(body).encode()
        ts, nonce = iso(now()), secrets.token_hex(16)
        sig = sign_object(self.key, "vowra/1 owner-request", {"method": method, "path": path, "ts": ts, "nonce": nonce, "body": b64e(sha256(raw))})["sig"]
        headers = {
            "x-vowra-key": self.key.public_b64,
            "x-vowra-timestamp": ts,
            "x-vowra-nonce": nonce,
            "x-vowra-signature": sig,
            "content-type": "application/json",
        }
        r = self.http.request(method, path, content=raw or None, headers=headers)
        data = r.json() if r.content else {}
        if r.status_code >= 400:
            raise OwnerError(r.status_code, data.get("error", {}).get("message", r.text))
        return data


class OwnerError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"{status}: {message}")
        self.status, self.message = status, message


def signup(node_url: str, name: str, handle: str | None, client: httpx.Client | None = None) -> tuple[SigningKey, dict[str, Any]]:
    key = SigningKey()
    ts = iso(now())
    proof = sign_object(key, "vowra/1 signup", {"display_name": name, "owner_key": key.public_b64, "ts": ts})["sig"]
    body = {"display_name": name, "handle": handle, "owner_key": key.public_b64, "ts": ts, "proof": proof}
    r = (client or httpx.Client(timeout=20)).post(node_url.rstrip("/") + "/v1/accounts", json=body)
    if r.status_code >= 400:
        raise OwnerError(r.status_code, r.json().get("error", {}).get("message", r.text))
    acct: dict[str, Any] = r.json()
    return key, acct


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="vowra", description="Vowra owner CLI")
    ap.add_argument("--profile", default=os.environ.get("VOWRA_PROFILE", "default"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="create an account on a node")
    p.add_argument("--node", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--handle")
    sub.add_parser("me")
    p = sub.add_parser("invite")
    p.add_argument("--preset")
    p.add_argument("--note")
    p = sub.add_parser("connect")
    p.add_argument("target", help="invite link or @handle")
    p.add_argument("--preset")
    sub.add_parser("contacts")
    for c in ("accept", "decline", "pause", "resume", "end", "block", "unblock"):
        p = sub.add_parser(c)
        p.add_argument("contact_id")
        if c == "accept":
            p.add_argument("--preset")
    p = sub.add_parser("preset")
    p.add_argument("contact_id")
    p.add_argument("preset")
    p = sub.add_parser("timeline")
    p.add_argument("contact_id")
    sub.add_parser("approvals")
    p = sub.add_parser("approve")
    p.add_argument("approval_id")
    p.add_argument("--text", help="send this instead; required when an agent asked you to answer")
    p = sub.add_parser("reject")
    p.add_argument("approval_id")
    sub.add_parser("agents")
    p = sub.add_parser("token", help="create an agent with a static token")
    p.add_argument("label")
    p.add_argument("--name", help="identifier, for example claude in @you/claude")
    p.add_argument("--no-private-access", action="store_true", help="this agent can't see private information, so its free text may go out on its own")
    p = sub.add_parser("private-access", help="say whether an agent has access to private information")
    p.add_argument("agent")
    p.add_argument("answer", choices=("yes", "no"))
    p = sub.add_parser("share", help="choose which of your agents a contact can reach")
    p.add_argument("contact_id")
    p.add_argument("agents", nargs="*", help="agent names or ids; 'all' for every agent; nothing for none")
    p = sub.add_parser("reassign", help="give a received item to another agent")
    p.add_argument("item_id")
    p.add_argument("agent", help="agent name or id, or 'any'")
    sub.add_parser("protected", help="list protected values")
    p = sub.add_parser("protect", help="add a protected value (you are asked for it)")
    p.add_argument("label")
    p = sub.add_parser("unprotect")
    p.add_argument("protected_id")
    p = sub.add_parser("revoke")
    p.add_argument("agent_id")
    sub.add_parser("rules")
    p = sub.add_parser("add-rule")
    p.add_argument("json")
    p = sub.add_parser("delete-rule")
    p.add_argument("rule_id")
    sub.add_parser("events")
    sub.add_parser("verify")
    p = sub.add_parser("handle")
    p.add_argument("handle", nargs="?")
    a = ap.parse_args(argv)
    try:
        _run(a)
    except OwnerError as e:
        sys.exit(f"error: {e.message}")


def _run(a: argparse.Namespace) -> None:

    if a.cmd == "init":
        path = _profile_path(a.profile)
        if path.exists():
            sys.exit(f"profile {a.profile!r} exists at {path}")
        key, acct = signup(a.node, a.name, a.handle)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"node": a.node, "owner_key": b64e(key.seed), "account": acct["id"]}, f)
        print(json.dumps(acct, indent=2))
        print(f"\nSaved owner key to {path}. Connect your assistant with MCP URL: {acct['mcp_url']}", file=sys.stderr)
        return
    prof = _load(a.profile)
    o = Owner(prof["node"], SigningKey(b64d(prof["owner_key"])))

    def agent_id(name: str) -> str:
        for x in o.call("GET", "/v1/owner/agents"):
            if name in (x["id"], x["name"], x["identifier"]):
                return str(x["id"])
        sys.exit(f"error: no agent named {name}")

    calls: dict[str, Any] = {
        "me": lambda: o.call("GET", "/v1/owner/me"),
        "invite": lambda: o.call("POST", "/v1/owner/invites", {"preset": a.preset, "note": a.note}),
        "connect": lambda: o.call(
            "POST", "/v1/owner/connect", {"handle": a.target.lstrip("@"), "preset": a.preset} if "#" not in a.target else {"link": a.target, "preset": a.preset}
        ),
        "contacts": lambda: o.call("GET", "/v1/owner/contacts"),
        "accept": lambda: o.call("POST", f"/v1/owner/contacts/{a.contact_id}/accept", {"preset": getattr(a, "preset", None)}),
        "decline": lambda: o.call("POST", f"/v1/owner/contacts/{a.contact_id}/decline", {}),
        "preset": lambda: o.call("PUT", f"/v1/owner/contacts/{a.contact_id}/preset", {"preset": a.preset}),
        "timeline": lambda: o.call("GET", f"/v1/owner/contacts/{a.contact_id}/timeline"),
        "approvals": lambda: o.call("GET", "/v1/owner/approvals"),
        "approve": lambda: o.call("POST", f"/v1/owner/approvals/{a.approval_id}/approve", {"parts": [{"type": "text", "text": a.text}]} if a.text else {}),
        "reject": lambda: o.call("POST", f"/v1/owner/approvals/{a.approval_id}/decline", {}),
        "agents": lambda: o.call("GET", "/v1/owner/agents"),
        "token": lambda: o.call("POST", "/v1/owner/agents/tokens", {"label": a.label, "name": a.name, "private_access": not a.no_private_access}),
        "private-access": lambda: o.call("PATCH", f"/v1/owner/agents/{agent_id(a.agent)}", {"private_access": a.answer == "yes"}),
        "share": lambda: o.call(
            "PUT", f"/v1/owner/contacts/{a.contact_id}/agents", {"agents": "all" if a.agents == ["all"] else [agent_id(x) for x in a.agents]}
        ),
        "reassign": lambda: o.call("POST", f"/v1/owner/items/{a.item_id}/reassign", {"agent_id": None if a.agent == "any" else agent_id(a.agent)}),
        "protected": lambda: o.call("GET", "/v1/owner/protected"),
        "protect": lambda: o.call("POST", "/v1/owner/protected", {"label": a.label, "value": getpass.getpass("Value to protect: ")}),
        "unprotect": lambda: o.call("DELETE", f"/v1/owner/protected/{a.protected_id}"),
        "revoke": lambda: o.call("POST", f"/v1/owner/agents/{agent_id(a.agent_id)}/revoke", {}),
        "rules": lambda: o.call("GET", "/v1/owner/rules"),
        "add-rule": lambda: o.call("POST", "/v1/owner/rules", json.loads(a.json)),
        "delete-rule": lambda: o.call("DELETE", f"/v1/owner/rules/{a.rule_id}"),
        "events": lambda: o.call("GET", "/v1/owner/events"),
        "verify": lambda: o.call("GET", "/v1/owner/events/verify"),
        "handle": lambda: o.call("PUT", "/v1/owner/me/handle", {"handle": a.handle}),
    }
    for c in ("pause", "resume", "end", "block", "unblock"):
        calls[c] = lambda c=c: o.call("POST", f"/v1/owner/contacts/{a.contact_id}/{c}", {})
    print(json.dumps(calls[a.cmd](), indent=2))
