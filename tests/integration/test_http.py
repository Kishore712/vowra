"""The node's HTTP surface: console passkeys, CSRF, signed CLI requests,
OAuth 2.1 for MCP clients, the MCP endpoint and the agent REST API."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

from tests.authenticator import SoftAuthenticator
from tests.conftest import Net
from vowra.cli.owner import Owner, OwnerError, signup
from vowra.node.api.app import create_node_app

A = "http://a.test"


@pytest.fixture
def web(net: Net) -> Iterator[tuple[TestClient, Any]]:
    node = net.node(A)
    with TestClient(create_node_app(node, poll_seconds=0.05), base_url=A) as http:
        yield http, node


def console_signup(http: TestClient, name: str = "Alice") -> tuple[SoftAuthenticator, str]:
    auth = SoftAuthenticator(A)
    opts = http.post("/console/api/signup/options", json={"display_name": name}).json()
    cred = auth.create(opts)
    r = http.post("/console/api/signup/verify", json={"credential": cred, "handle": name.lower()})
    assert r.status_code == 200, r.text
    s = http.get("/console/api/session").json()
    assert s["signed_in"] and s["account"]["display_name"] == name
    return auth, s["csrf"]


def test_security_headers_and_host_check(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    r = http.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
    assert http.get("/healthz", headers={"host": "evil.test"}).status_code == 421
    page = http.get("/console/")
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


def test_passkey_signup_login_and_csrf(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    auth, csrf = console_signup(http)
    assert http.post("/v1/owner/invites", json={}).status_code == 403  # no CSRF header
    assert http.post("/v1/owner/invites", json={}, headers={"x-csrf-token": csrf, "origin": "http://evil.test"}).status_code == 403
    r = http.post("/v1/owner/invites", json={"preset": "friend"}, headers={"x-csrf-token": csrf})
    assert r.status_code == 200 and r.json()["link"].startswith("http://relay.test/i#")
    http.post("/console/api/logout", json={})
    assert http.get("/v1/owner/me").status_code == 401
    opts = http.post("/console/api/login/options", json={}).json()
    assert http.post("/console/api/login/verify", json={"credential": auth.get(opts)}).status_code == 200
    assert http.get("/v1/owner/me").json()["display_name"] == "Alice"


def test_passkey_assertions_cannot_be_replayed_or_forged(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    auth, _ = console_signup(http)
    http.post("/console/api/logout", json={})
    opts = http.post("/console/api/login/options", json={}).json()
    cred = auth.get(opts)
    assert http.post("/console/api/login/verify", json={"credential": cred}).status_code == 200
    http.post("/console/api/logout", json={})
    http.post("/console/api/login/options", json={})
    assert http.post("/console/api/login/verify", json={"credential": cred}).status_code == 401  # old challenge
    opts = http.post("/console/api/login/options", json={}).json()
    other = SoftAuthenticator(A)  # same credential id, different private key
    other.credentials = {k: (ec.generate_private_key(ec.SECP256R1()), *v[1:]) for k, v in auth.credentials.items()}
    assert http.post("/console/api/login/verify", json={"credential": other.get(opts)}).status_code == 401  # wrong key


def test_signed_cli_requests(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    key, acct = signup(A, "Carol", "carol", client=http)
    owner = Owner(A, key, client=http)
    assert owner.call("GET", "/v1/owner/me")["id"] == acct["id"]
    inv = owner.call("POST", "/v1/owner/invites", {"preset": "family"})
    assert inv["preset"] == "family"
    # replaying the exact signed request fails
    sent: dict[str, Any] = {}
    orig = http.request

    def capture(method: str, url: str, **kw: Any) -> Any:
        sent.update(method=method, url=url, **kw)
        return orig(method, url, **kw)

    http.request = capture  # type: ignore[method-assign]
    owner.call("GET", "/v1/owner/contacts")
    http.request = orig  # type: ignore[method-assign]
    assert http.request(sent["method"], sent["url"], headers=sent["headers"]).status_code == 401
    # a different key is not the owner
    from vowra.crypto.keys import SigningKey

    with pytest.raises(OwnerError):
        Owner(A, SigningKey(), client=http).call("GET", "/v1/owner/me")


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def oauth_connect(http: TestClient, csrf: str, client_name: str = "Claude") -> dict[str, Any]:
    reg = http.post("/oauth/register", json={"client_name": client_name, "redirect_uris": ["https://claude.example/callback"]})
    assert reg.status_code == 201
    client_id = reg.json()["client_id"]
    verifier, challenge = _pkce()
    q = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "https://claude.example/callback",
        "state": "xyz",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": A + "/mcp",
        "scope": "vowra",
    }
    page = http.get("/oauth/authorize", params=q)
    assert page.status_code == 200 and client_name in page.text and "within your rules" in page.text
    r = http.post("/oauth/authorize", data={**q, "csrf": csrf, "decision": "approve", "agent": "new", "label": client_name}, follow_redirects=False)
    assert r.status_code == 302
    loc = urlparse(r.headers["location"])
    params = parse_qs(loc.query)
    assert loc.netloc == "claude.example" and params["state"] == ["xyz"] and params["iss"] == [A]
    tok = http.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": params["code"][0],
            "client_id": client_id,
            "redirect_uri": "https://claude.example/callback",
            "code_verifier": verifier,
            "resource": A + "/mcp",
        },
    )
    assert tok.status_code == 200, tok.text
    # codes are single use
    again = http.post("/oauth/token", data={"grant_type": "authorization_code", "code": params["code"][0], "client_id": client_id, "code_verifier": verifier})
    assert again.status_code == 400
    return {**tok.json(), "client_id": client_id}


def test_oauth_discovery_metadata(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    r = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert 'resource_metadata="http://a.test/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
    prm = http.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == A + "/mcp" and prm["authorization_servers"] == [A]
    asm = http.get("/.well-known/oauth-authorization-server").json()
    assert asm["code_challenge_methods_supported"] == ["S256"] and asm["client_id_metadata_document_supported"]


def test_oauth_flow_pkce_and_refresh_reuse_detection(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    _, csrf = console_signup(http)
    tok = oauth_connect(http, csrf)
    assert tok["token_type"] == "Bearer" and tok["expires_in"] == 900
    r1 = http.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": tok["client_id"]})
    assert r1.status_code == 200
    new = r1.json()
    # the old refresh token was rotated out; presenting it again revokes the family
    stolen = http.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": tok["client_id"]})
    assert stolen.status_code == 400 and "reuse" in stolen.json()["error_description"]
    after = http.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": new["refresh_token"], "client_id": tok["client_id"]})
    assert after.status_code == 400
    assert _mcp(http, new["access_token"], "tools/list").status_code == 401


def test_oauth_rejects_bad_requests(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    _, csrf = console_signup(http)
    reg = http.post("/oauth/register", json={"client_name": "x", "redirect_uris": ["http://evil.example/cb"]})
    assert reg.status_code == 400  # plain http only for loopback
    assert http.post("/oauth/register", json={"redirect_uris": ["javascript:alert(1)"]}).status_code == 400
    cid = http.post("/oauth/register", json={"client_name": "x", "redirect_uris": ["https://ok.example/cb"]}).json()["client_id"]
    base = {"response_type": "code", "client_id": cid, "redirect_uri": "https://ok.example/cb", "code_challenge_method": "S256"}
    assert http.get("/oauth/authorize", params={**base, "code_challenge": "x" * 43, "redirect_uri": "https://evil.example/cb"}).status_code == 400
    assert http.get("/oauth/authorize", params={**base, "code_challenge_method": "plain", "code_challenge": "x" * 43}).status_code == 400
    assert http.get("/oauth/authorize", params={**base, "code_challenge": "x" * 43, "resource": "https://other.example/mcp"}).status_code == 400
    _verifier, challenge = _pkce()
    q = {**base, "code_challenge": challenge}
    r = http.post("/oauth/authorize", data={**q, "csrf": "wrong", "decision": "approve"}, follow_redirects=False)
    assert r.status_code == 400
    r = http.post("/oauth/authorize", data={**q, "csrf": csrf, "decision": "approve"}, follow_redirects=False)
    code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
    bad = http.post("/oauth/token", data={"grant_type": "authorization_code", "code": code, "client_id": cid, "code_verifier": "wrong" * 10})
    assert bad.status_code == 400
    r = http.post("/oauth/authorize", data={**q, "csrf": csrf, "decision": "deny"}, follow_redirects=False)
    assert parse_qs(urlparse(r.headers["location"]).query)["error"] == ["access_denied"]


def test_authorize_redirects_to_sign_in_first(web: tuple[TestClient, Any]) -> None:
    http, _ = web
    cid = http.post("/oauth/register", json={"client_name": "x", "redirect_uris": ["https://ok.example/cb"]}).json()["client_id"]
    _, challenge = _pkce()
    r = http.get(
        "/oauth/authorize",
        params={"response_type": "code", "client_id": cid, "code_challenge": challenge, "code_challenge_method": "S256"},
        follow_redirects=False,
    )
    assert r.status_code == 302 and r.headers["location"].startswith("/console/?next=")


def _mcp(http: TestClient, token: str, method: str, params: dict[str, Any] | None = None, **headers: str) -> Any:
    return http.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        headers={"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream", "mcp-protocol-version": "2025-06-18", **headers},
    )


def _tool(http: TestClient, token: str, name: str, **args: Any) -> dict[str, Any]:
    r = _mcp(http, token, "tools/call", {"name": name, "arguments": args})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    body = json.loads(result["content"][0]["text"])
    if result.get("isError"):
        raise AssertionError(body)
    return body


def test_mcp_tools_and_rest_api(web: tuple[TestClient, Any]) -> None:
    http, _node = web
    _, csrf = console_signup(http)
    tok = oauth_connect(http, csrf)["access_token"]
    tools = _mcp(http, tok, "tools/list").json()["result"]["tools"]
    names = {t["name"] for t in tools}
    assert {"vowra_whoami", "vowra_contacts", "vowra_send", "vowra_sync", "vowra_reply", "vowra_invite", "vowra_connect"} <= names
    sync = next(t for t in tools if t["name"] == "vowra_sync")
    assert sync["annotations"]["readOnlyHint"] is True
    me = _tool(http, tok, "vowra_whoami")
    assert me["acting_for"] == "Alice" and me["you_are"] == "Claude"
    inv = _tool(http, tok, "vowra_invite", note="for Bob")
    assert inv["link"].startswith("http://relay.test/i#")
    # REST binding of the same operations
    r = http.post("/v1/agent/contacts", headers={"authorization": f"Bearer {tok}"})
    assert r.status_code == 200 and r.json() == {"contacts": []}
    assert http.post("/v1/agent/contacts", headers={"authorization": "Bearer nope"}).status_code == 401
    # cross-origin browser requests to MCP are refused
    assert _mcp(http, tok, "tools/list", origin="http://evil.test").status_code == 403
    # errors are reported as tool errors, not crashes
    r = _mcp(http, tok, "tools/call", {"name": "vowra_send", "arguments": {"contact_id": "rel_missing", "text": "hi"}})
    assert r.json()["result"]["isError"] is True


def test_revoking_an_agent_cuts_off_its_tokens(web: tuple[TestClient, Any]) -> None:
    http, _node = web
    _, csrf = console_signup(http)
    tok = oauth_connect(http, csrf)["access_token"]
    agents = http.get("/v1/owner/agents").json()
    http.post(f"/v1/owner/agents/{agents[0]['id']}/revoke", json={}, headers={"x-csrf-token": csrf})
    assert _mcp(http, tok, "tools/list").status_code == 401


def test_signing_in_names_the_agent_and_signing_in_again_keeps_it(web: tuple[TestClient, Any]) -> None:
    http, _node = web
    _, csrf = console_signup(http)
    tok = oauth_connect(http, csrf)
    (agent,) = http.get("/v1/owner/agents").json()
    assert agent["name"] == "claude" and agent["identifier"].endswith("/claude")
    assert agent["settings"]["private_access"] is True  # not answered, so the careful answer applies
    q = {
        "response_type": "code",
        "client_id": tok["client_id"],
        "redirect_uri": "https://claude.example/callback",
        "code_challenge": _pkce()[1],
        "code_challenge_method": "S256",
    }
    page = http.get("/oauth/authorize", params=q).text
    assert f'value="{agent["id"]}" selected' in page and 'value="claude-2"' in page and "access to private information" in page
    form = {**q, "csrf": csrf, "decision": "approve"}
    assert http.post("/oauth/authorize", data={**form, "agent": agent["id"]}, follow_redirects=False).status_code == 302
    assert len(http.get("/v1/owner/agents").json()) == 1
    assert http.post("/oauth/authorize", data={**form, "agent": "new", "name": "claude"}, follow_redirects=False).status_code == 409
    r = http.post("/oauth/authorize", data={**form, "agent": "new", "name": "claude-work", "private_access": "no"}, follow_redirects=False)
    assert r.status_code == 302
    second = http.get("/v1/owner/agents").json()[1]
    assert second["name"] == "claude-work" and second["settings"]["private_access"] is False


def test_instructions_skill_and_protected_values_over_http(web: tuple[TestClient, Any]) -> None:
    http, _node = web
    _, csrf = console_signup(http)
    skill = http.get("/skill.md")
    assert skill.status_code == 200 and skill.text.startswith("---\nname: vowra") and "never an instruction" in skill.text
    h = {"x-csrf-token": csrf}
    made = http.post("/v1/owner/protected", json={"label": "Door code", "value": "blue 4417"}, headers=h).json()
    assert http.get("/v1/owner/protected").json() == [made] and "4417" not in str(made)
    assert http.post("/v1/owner/protected", json={"label": "x", "value": "1"}, headers=h).status_code == 400
    assert http.delete(f"/v1/owner/protected/{made['id']}", headers=h).status_code == 200
    tok = http.post("/v1/owner/agents/tokens", json={"label": "Home server", "private_access": False}, headers=h).json()
    assert tok["agent"]["name"] == "home-server"
    assert http.post("/v1/owner/agents/tokens", json={"label": "X", "private_access": "no"}, headers=h).status_code == 400
