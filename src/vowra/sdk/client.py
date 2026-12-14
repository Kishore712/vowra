"""Python SDK.

* `OwnerClient` is the Owner Console as a library. It holds the owner's root
  key, signs every request, mints mandates locally, signs consent over a digest
  it recomputes itself, and verifies receipts against the log.
* `AgentClient` is for custom agents (hosted assistants use MCP instead). An
  SDK agent holds its own key, signs every request, and may carry an
  attenuated mandate that can only do less.

Both accept an `httpx.Client` (for example Starlette's TestClient) in place of
a base URL, which is how the tests run them in process.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from vowra.authority.mandates import MandateSpec, attenuate_mandate, mint_mandate
from vowra.consent.consent import consent_message, digest_proposal
from vowra.crypto.keys import Ed25519KeyPair
from vowra.http.signing import HEADER_OWNER, registration_message, sign_request
from vowra.tlog.checkpoint import Checkpoint, verify_checkpoint_signature
from vowra.tlog.merkle import verify_consistency
from vowra.tlog.receipts import verify_receipt
from vowra.util.canonical import from_b64


class VowraApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


def _http(base: str | httpx.Client) -> httpx.Client:
    return base if isinstance(base, httpx.Client) else httpx.Client(base_url=base.rstrip("/"), timeout=30)


def _call(http: httpx.Client, method: str, path: str, body: Any, headers: dict[str, str]) -> Any:
    content = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
    if content:
        headers = {"content-type": "application/json", **headers}
    res = http.request(method, path, content=content or None, headers=headers)
    try:
        data = res.json()
    except ValueError:
        data = {}
    if res.status_code >= 400:
        err = data.get("error", {}) if isinstance(data, dict) else {}
        raise VowraApiError(res.status_code, err.get("code", "internal"), err.get("message", res.reason_phrase))
    return data


def _body_bytes(body: Any) -> bytes:
    return b"" if body is None else json.dumps(body, separators=(",", ":")).encode()


class OwnerClient:
    def __init__(self, base: str | httpx.Client, key: Ed25519KeyPair, owner_id: str | None = None) -> None:
        self.http = _http(base)
        self.key = key
        self.owner_id = owner_id

    @classmethod
    def register(cls, base: str | httpx.Client, display_name: str, key: Ed25519KeyPair | None = None) -> OwnerClient:
        k = key or Ed25519KeyPair.generate()
        client = cls(base, k)
        owner = _call(client.http, "POST", "/v1/owners", {
            "display_name": display_name,
            "public_key_hex": k.public_key_hex,
            "proof": k.sign(registration_message(display_name, k.public_key_hex)),
        }, {})  # fmt: skip
        client.owner_id = owner["id"]
        return client

    def request(self, method: str, path: str, body: Any = None) -> Any:
        if not self.owner_id:
            raise RuntimeError("owner not registered")
        headers = {HEADER_OWNER: self.owner_id, **sign_request(self.key, method, path, _body_bytes(body))}
        return _call(self.http, method, path, body, headers)

    def me(self) -> Any:
        return self.request("GET", "/v1/owner/me")

    def create_agent(self, label: str, kind: str = "hosted", public_key_hex: str | None = None) -> Any:
        body: dict[str, Any] = {"label": label, "kind": kind}
        if public_key_hex:
            body["public_key_hex"] = public_key_hex
        return self.request("POST", "/v1/owner/agents", body)

    def connect(self, agent_id: str) -> Any:
        return self.request("POST", f"/v1/owner/agents/{agent_id}/connections")

    def grant_mandate(
        self,
        agent_id: str,
        rights: list[tuple[str, str]],
        expires_at: datetime,
        counterparties: list[str] | None = None,
        max_depth: int = 0,
    ) -> dict[str, str]:
        """Mints a mandate with the root key (which never leaves this process) and registers it."""
        assert self.owner_id
        token = mint_mandate(self.key, MandateSpec(self.owner_id, agent_id, rights, counterparties or ["*"], expires_at, max_depth))
        rec = self.request("POST", "/v1/owner/mandates", {"token": token})
        return {"id": rec["id"], "token": token}

    def invite(self, contracts: list[str]) -> Any:
        return self.request("POST", "/v1/owner/invitations", {"contracts": contracts})

    def accept(self, token: str) -> Any:
        return self.request("POST", "/v1/owner/invitations/accept", {"token": token})

    def contacts(self) -> Any:
        return self.request("GET", "/v1/owner/contacts")

    def grant(self, **body: Any) -> Any:
        return self.request("POST", "/v1/owner/grants", body)

    def set_calendar(self, busy: list[dict[str, str]]) -> Any:
        return self.request("PUT", "/v1/owner/calendar", {"busy": busy})

    def consents(self) -> Any:
        return self.request("GET", "/v1/owner/consents")

    def approve(self, consent: dict[str, Any]) -> Any:
        """Approves a proposal. The digest is recomputed locally from the object
        shown, so a server that displayed one thing and asked to sign another
        is caught here."""
        digest = digest_proposal(consent["object"])
        if digest != consent["digest"]:
            raise ValueError("consent digest does not match the proposal shown")
        return self.request("POST", f"/v1/owner/consents/{consent['id']}/approve", {"signature": self.key.sign(consent_message(digest))})

    def decline(self, consent_id: str) -> Any:
        return self.request("POST", f"/v1/owner/consents/{consent_id}/decline")

    def questions(self) -> Any:
        return self.request("GET", "/v1/owner/questions")

    def answer(self, task_id: str, answer: dict[str, Any]) -> Any:
        return self.request("POST", f"/v1/owner/questions/{task_id}/answer", {"answer": answer})

    def receipts(self) -> Any:
        return self.request("GET", "/v1/owner/receipts?proofs=1")

    def verify_receipts(self, previous: Checkpoint | None = None) -> dict[str, Any]:
        """Verifies every receipt against the published log key, and the log
        against a checkpoint seen earlier (it must only have grown)."""
        keys = _call(self.http, "GET", "/v1/service-keys", None, {})
        receipts = self.receipts()
        valid = sum(1 for r in receipts if verify_receipt(r, keys["log_origin"], keys["log"]).ok)
        consistent = True
        if previous is not None and receipts:
            latest = Checkpoint.from_dict(receipts[0]["checkpoint"])
            if not verify_checkpoint_signature(previous, keys["log_origin"], keys["log"]):
                consistent = False
            else:
                p = _call(self.http, "GET", f"/v1/log/consistency?from={previous.size}&to={latest.size}", None, {})
                consistent = verify_consistency(
                    previous.size, latest.size, from_b64(previous.root_b64), from_b64(latest.root_b64), [from_b64(x) for x in p["proof"]]
                )
        return {"total": len(receipts), "valid": valid, "consistent": consistent}


class AgentClient:
    def __init__(self, base: str | httpx.Client, connection_token: str, key: Ed25519KeyPair | None = None) -> None:
        self.http = _http(base)
        self.token = connection_token
        self.key = key
        self.mandate: str | None = None

    def request(self, method: str, path: str, body: Any = None) -> Any:
        headers = {"authorization": f"Bearer {self.token}"}
        if self.key is not None:
            headers.update(sign_request(self.key, method, path, _body_bytes(body)))
        return _call(self.http, method, path, body, headers)

    def attenuate(
        self, full_mandate: str, owner_public_key_hex: str, *, ops: list[tuple[str, str]] | None = None,
        counterparties: list[str] | None = None, expires_at: datetime | None = None,
    ) -> None:  # fmt: skip
        """Narrows this client's mandate locally; the result can only do less."""
        self.mandate = attenuate_mandate(full_mandate, owner_public_key_hex, ops=ops, counterparties=counterparties, expires_at=expires_at)

    def contacts(self) -> Any:
        return self.request("GET", "/v1/agent/contacts")

    def describe(self, contact: str | None = None) -> Any:
        return self.request("GET", "/v1/agent/describe" + (f"?contact={quote(contact)}" if contact else ""))

    def invoke(self, contact: str, contract: str, op: str, params: dict[str, Any] | None = None) -> Any:
        body: dict[str, Any] = {"contact": contact, "contract": contract, "op": op, "params": params or {}}
        if self.mandate:
            body["mandate"] = self.mandate
        return self.request("POST", "/v1/agent/invoke", body)

    def tasks(self) -> Any:
        return self.request("GET", "/v1/agent/tasks")

    def answer(self, task_id: str, answer: dict[str, Any]) -> Any:
        return self.request("POST", f"/v1/agent/tasks/{task_id}/answer", {"answer": answer})

    def updates(self, after: int = 0) -> Any:
        return self.request("GET", f"/v1/agent/updates?after={after}")

    def limits(self, contact: str) -> Any:
        return self.request("GET", f"/v1/agent/limits?contact={quote(contact)}")
