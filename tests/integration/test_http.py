"""The HTTP API through the Python SDK, against a real server."""

from __future__ import annotations

import base64
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from tests.integration.conftest import LiveServer
from vowra.authority.mandates import ANSWER_RIGHT
from vowra.crypto.keys import Ed25519KeyPair
from vowra.http.signing import HEADER_OWNER, registration_message, sign_request
from vowra.sdk.client import AgentClient, OwnerClient, VowraApiError
from vowra.tlog.checkpoint import Checkpoint

RIGHTS = [("meet@1", "ask_availability"), ("meet@1", "ask_meeting_format"), ("meet@1", "propose_meeting"), ("meet@1", ANSWER_RIGHT)]


def busy(day_offset: int, ranges: list[tuple[int, int]]) -> list[dict[str, str]]:
    n = datetime.now(UTC)
    base = datetime(n.year, n.month, n.day, tzinfo=UTC) + timedelta(days=day_offset)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    return [{"start": (base + timedelta(hours=a)).strftime(fmt), "end": (base + timedelta(hours=b)).strftime(fmt)} for a, b in ranges]


@dataclasses.dataclass
class Net:
    live: LiveServer
    alice: OwnerClient
    bob: OwnerClient
    alice_agent: AgentClient
    bob_agent: AgentClient
    a_sees_b: str

    @property
    def base(self) -> str:
        return self.live.base


@pytest.fixture(scope="module")
def net(live: LiveServer) -> Net:
    base = live.base
    alice, bob = OwnerClient.register(base, "Alice"), OwnerClient.register(base, "Bob")
    aa, ba = alice.create_agent("alice assistant"), bob.create_agent("bob assistant")
    alice_agent = AgentClient(base, alice.connect(aa["id"])["token"])
    bob_agent = AgentClient(base, bob.connect(ba["id"])["token"])
    expires = datetime.now(UTC) + timedelta(days=30)
    alice.grant_mandate(aa["id"], RIGHTS, expires)
    bob.grant_mandate(ba["id"], RIGHTS, expires)
    accepted = bob.accept(alice.invite(["meet@1"])["token"])
    a_sees_b = alice.contacts()[0]["pid"]
    bob.grant(contact=accepted["contact"], contract="meet@1", ops=["ask_availability", "ask_meeting_format", "propose_meeting"],
              budgets={"availability": 24, "meeting_format": 4})  # fmt: skip
    alice.set_calendar([])
    bob.set_calendar(busy(1, [(9, 12)]))
    return Net(live, alice, bob, alice_agent, bob_agent, a_sees_b)


class rejects:
    """Asserts the block raises VowraApiError with this status and code."""

    def __init__(self, status: int, code: str) -> None:
        self.status, self.code = status, code

    def __enter__(self) -> None:
        return None

    def __exit__(self, et: Any, e: Any, tb: Any) -> bool:
        assert isinstance(e, VowraApiError), f"expected VowraApiError, got {e!r}"
        assert (e.status, e.code) == (self.status, self.code)
        return True


def test_full_meeting_flow_through_the_sdk(net: Net) -> None:
    avail = net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_availability", {"window_days": 2, "duration_minutes": 60})
    assert avail["state"] == "delivered"
    net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_meeting_format")
    [task] = net.bob_agent.tasks()
    assert net.bob_agent.answer(task["id"], {"format": "in_person"}) == {"status": "released"}
    proposed = net.alice_agent.invoke(
        net.a_sees_b, "meet@1", "propose_meeting", {"slot_ref": avail["result"]["slots"][0]["ref"], "format": "in_person"}
    )
    assert proposed["state"] == "awaiting_consent"
    [consent] = net.bob.consents()
    confirmed = net.bob.approve(consent)
    assert confirmed["interaction"]["state"] == "confirmed"
    assert [e["state"] for e in confirmed["effects"]] == ["done", "done"]
    n = len(net.alice.receipts())
    assert net.alice.verify_receipts() == {"total": n, "valid": n, "consistent": True}
    updates = net.alice_agent.updates()
    assert [u["type"] for u in updates][-2:] == ["confirmed", "effect"]
    assert net.alice_agent.updates(after=updates[-1]["seq"]) == []


def test_sdk_refuses_to_sign_a_digest_that_does_not_match_what_is_shown(net: Net) -> None:
    avail = net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_availability", {"window_days": 2, "duration_minutes": 60})
    net.alice_agent.invoke(net.a_sees_b, "meet@1", "propose_meeting", {"slot_ref": avail["result"]["slots"][1]["ref"], "format": "video"})
    [consent] = net.bob.consents()
    tampered = {**consent, "object": {**consent["object"], "details": {**consent["object"]["details"], "format": "in_person"}}}
    with pytest.raises(ValueError, match="digest"):
        net.bob.approve(tampered)
    net.bob.decline(consent["id"])
    assert net.bob.consents() == []


def test_public_endpoints_need_no_auth(net: Net) -> None:
    res = httpx.get(f"{net.base}/v1/log/checkpoint")
    assert res.status_code == 200
    cp = res.json()
    assert cp["origin"] == "vowra.local/log"
    keys = httpx.get(f"{net.base}/v1/service-keys").json()
    assert len(keys["pdp"]) == 64
    assert httpx.get(f"{net.base}/v1/log/consistency?from=1&to={cp['size']}").status_code == 200
    assert httpx.get(f"{net.base}/v1/log/consistency?from=9&to=1").status_code == 400
    contracts = httpx.get(f"{net.base}/v1/contracts").json()
    assert {c["id"] for c in contracts} >= {"meet@1"}


def test_detects_a_log_rewritten_since_a_kept_checkpoint(net: Net) -> None:
    kept = Checkpoint.from_dict(httpx.get(f"{net.base}/v1/log/checkpoint").json())
    net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30})
    assert net.alice.verify_receipts(kept)["consistent"] is True
    forged = dataclasses.replace(kept, root_b64=base64.b64encode(b"\x07" * 32).decode())
    assert net.alice.verify_receipts(forged)["consistent"] is False


# ---------------------------------------------------------- owner authentication


def test_registration_needs_proof_of_the_key(net: Net) -> None:
    k = Ed25519KeyPair.generate()
    body = {"display_name": "Eve", "public_key_hex": k.public_key_hex, "proof": "AAAA"}
    assert httpx.post(f"{net.base}/v1/owners", json=body).status_code == 401
    other = Ed25519KeyPair.generate().sign(registration_message("Eve", k.public_key_hex))
    assert httpx.post(f"{net.base}/v1/owners", json={**body, "proof": other}).status_code == 401
    good = k.sign(registration_message("Eve", k.public_key_hex))
    assert httpx.post(f"{net.base}/v1/owners", json={**body, "proof": good}).status_code == 200
    assert httpx.post(f"{net.base}/v1/owners", json={**body, "proof": good}).status_code == 409


def test_refuses_unsigned_wrongly_signed_replayed_and_stale_requests(net: Net) -> None:
    path = "/v1/owner/me"
    assert net.alice.owner_id

    def get(headers: dict[str, str]) -> int:
        return httpx.get(net.base + path, headers={HEADER_OWNER: net.alice.owner_id or "", **headers}).status_code

    assert get({}) == 401
    assert get(sign_request(Ed25519KeyPair.generate(), "GET", path, "")) == 401
    signed = sign_request(net.alice.key, "GET", path, "")
    assert get(signed) == 200
    assert get(signed) == 401, "replay"
    assert get(sign_request(net.alice.key, "GET", path, "", datetime.now(UTC) - timedelta(minutes=10))) == 401, "stale"
    assert get(sign_request(net.alice.key, "GET", path, "", datetime.now(UTC) + timedelta(minutes=10))) == 401, "future"
    assert get(sign_request(net.alice.key, "GET", "/v1/owner/grants", "")) == 401, "other path"


def test_the_signature_binds_method_path_and_body(net: Net) -> None:
    body = json.dumps({"data_class": "meet@1/availability", "budget": 50})
    headers = {HEADER_OWNER: net.alice.owner_id or "", "content-type": "application/json",
               **sign_request(net.alice.key, "PUT", "/v1/owner/coalition-budgets", body)}  # fmt: skip
    res = httpx.put(f"{net.base}/v1/owner/coalition-budgets", headers=headers, content=body.replace("50", "5000"))
    assert res.status_code == 401
    res = httpx.post(f"{net.base}/v1/owner/coalition-budgets", headers=headers, content=body)
    assert res.status_code in (401, 405)


def test_one_owner_never_acts_on_another_owners_objects(net: Net) -> None:
    bob_grants = net.bob.request("GET", "/v1/owner/grants")
    with rejects(404, "not_found"):
        net.alice.request("POST", f"/v1/owner/grants/{bob_grants[0]['id']}/revoke")
    assert net.bob.request("GET", "/v1/owner/grants")[0]["status"] == "active"


# ---------------------------------------------------------- agent authentication


def test_refuses_missing_and_unknown_bearer_tokens(net: Net) -> None:
    assert httpx.get(f"{net.base}/v1/agent/contacts").status_code == 401
    with rejects(401, "auth"):
        AgentClient(net.base, "vwc_bogus").contacts()


def test_sdk_agents_must_sign_their_requests(net: Net) -> None:
    key = Ed25519KeyPair.generate()
    sdk = net.alice.create_agent("custom agent", "sdk", key.public_key_hex)
    token = net.alice.connect(sdk["id"])["token"]
    with rejects(401, "auth"):
        AgentClient(net.base, token).contacts()
    with rejects(401, "auth"):
        AgentClient(net.base, token, Ed25519KeyPair.generate()).contacts()
    assert len(AgentClient(net.base, token, key).contacts()) == 1
    # An SDK agent cannot use the unsigned MCP route.
    assert httpx.post(f"{net.base}/mcp", json={}, headers={"authorization": f"Bearer {token}"}).status_code == 401


def test_an_agent_stops_working_the_moment_it_is_revoked(net: Net) -> None:
    ag = net.alice.create_agent("temp")
    client = AgentClient(net.base, net.alice.connect(ag["id"])["token"])
    client.contacts()
    net.alice.request("POST", f"/v1/owner/agents/{ag['id']}/revoke")
    with rejects(401, "auth"):
        client.contacts()


# ---------------------------------------------------------------- input handling


def test_unknown_endpoints_methods_and_bad_bodies(net: Net) -> None:
    assert httpx.get(f"{net.base}/v1/nope").status_code == 404
    assert httpx.delete(f"{net.base}/v1/contracts").status_code == 405
    ct = {"content-type": "application/json"}
    assert httpx.post(f"{net.base}/v1/owners", headers=ct, content="{not json").status_code == 400
    assert httpx.post(f"{net.base}/v1/owners", headers=ct, content='{"x": NaN}').status_code == 400
    assert httpx.post(f"{net.base}/v1/owners", headers={"content-type": "text/plain"}, content="x").status_code == 400
    assert httpx.post(f"{net.base}/v1/owners", headers=ct, content="[1, 2]").status_code == 400


def test_rejects_oversized_bodies(net: Net) -> None:
    assert httpx.post(f"{net.base}/v1/owners", json={"x": "a" * 70_000}).status_code == 400


def test_dns_rebinding_and_cross_origin_requests_are_refused(net: Net) -> None:
    assert httpx.get(f"{net.base}/healthz", headers={"host": "evil.example"}).status_code == 403
    assert httpx.get(f"{net.base}/healthz", headers={"origin": "https://evil.example"}).status_code == 403


def test_refusals_map_to_the_counterparty_codes_only(net: Net) -> None:
    r = net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30})
    assert r["state"] in ("delivered", "refused")
    with rejects(403, "generic"):
        net.alice_agent.invoke("pid_" + "f" * 32, "meet@1", "ask_availability", {"window_days": 1, "duration_minutes": 30})
    with rejects(400, "invalid_request"):
        net.alice_agent.invoke(net.a_sees_b, "meet@1", "ask_availability", {"window_days": 99, "duration_minutes": 30})


def test_every_response_sets_no_store_and_nosniff(net: Net) -> None:
    for res in (httpx.get(f"{net.base}/healthz"), httpx.get(f"{net.base}/v1/nope")):
        assert res.headers["cache-control"] == "no-store"
        assert res.headers["x-content-type-options"] == "nosniff"


def test_owner_views_never_include_secrets(net: Net) -> None:
    me = net.alice.me()
    assert "selection_secret" not in me
    blob = json.dumps([net.alice.request("GET", "/v1/owner/agents"), net.alice.request("GET", "/v1/owner/mandates")])
    assert "token_hash" not in blob and '"token"' not in blob
