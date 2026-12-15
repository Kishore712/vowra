"""The node's HTTP surface: MCP (/mcp), the agent REST API (/v1/agent), the
owner API (/v1/owner, console sessions or signed CLI requests), passkey
sign-in, the OAuth authorization server, and the console."""

from __future__ import annotations

import contextlib
import html
import logging
import threading
from collections.abc import AsyncIterator, Callable
from importlib import resources
from typing import Any
from urllib.parse import urlencode, urlparse

import anyio
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import Message, Receive, Scope, Send

from vowra import PROTOCOL, __version__
from vowra.crypto.keys import verify_object
from vowra.node import policy
from vowra.node.api import agent_ops
from vowra.node.api.mcp_server import SCOPE_TOKEN, build_mcp_server
from vowra.node.api.oauth import OAuthServer
from vowra.node.api.owner_auth import OwnerAuth
from vowra.node.core import Node, NodeError
from vowra.util import b64d, load_json_object, now, parse_iso

log = logging.getLogger("vowra.node")
SESSION_COOKIE = "vowra_session"
CHALLENGE_COOKIE = "vowra_challenge"
SECURITY_HEADERS = {"cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY"}
CONSOLE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
    "form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'"
)
MAX_BODY = 512 * 1024


def _error(e: NodeError) -> JSONResponse:
    return JSONResponse(e.to_dict(), status_code=e.status, headers=SECURITY_HEADERS)


def _ok(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=SECURITY_HEADERS)


CONSENT_FIELDS = ("csrf", "decision", "agent", "label", "name", "private_access")


class NodeApp:
    def __init__(
        self,
        node: Node,
        *,
        allowed_hosts: list[str] | None = None,
        poll_seconds: float = 2.0,
        allow_insecure_metadata: bool = False,
        secure_cookies: bool | None = None,
    ) -> None:
        self.node = node
        self.oauth = OAuthServer(node, allow_insecure_metadata=allow_insecure_metadata)
        self.auth = OwnerAuth(node)
        base = urlparse(node.config.base_url)
        self.origin = f"{base.scheme}://{base.netloc}"
        self.secure_cookies = base.scheme == "https" if secure_cookies is None else secure_cookies
        self.allowed_hosts = set(allowed_hosts or [base.netloc, base.hostname or "localhost"])
        self.poll_seconds = poll_seconds
        self.mcp = StreamableHTTPSessionManager(
            build_mcp_server(node, self._agent_auth),
            stateless=True,
            json_response=True,
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.starlette = Starlette(routes=self._routes(), lifespan=self._lifespan)

    # ----------------------------------------------------------------- plumbing
    @contextlib.asynccontextmanager
    async def _lifespan(self, app: Starlette) -> AsyncIterator[None]:
        thread = threading.Thread(target=self._pump_loop, name="vowra-pump", daemon=True)
        thread.start()
        async with self.mcp.run():
            yield
        self._stop.set()
        self._wake.set()

    def _pump_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.node.pump()
            except Exception:
                log.exception("pump failed")
            self._wake.wait(self.poll_seconds)
            self._wake.clear()

    def wake(self) -> None:
        self._wake.set()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            if headers.get("host", "") not in self.allowed_hosts:
                await JSONResponse({"error": {"code": "bad_host", "message": "unknown host"}}, status_code=421)(scope, receive, send)
                return
            if scope["path"] in ("/mcp", "/mcp/"):
                await self._handle_mcp(scope, receive, send, headers)
                return
        await self.starlette(scope, receive, send)

    def _agent_auth(self, token: str) -> tuple[str, dict[str, Any]]:
        return self.node.authenticate_agent(token)

    async def _handle_mcp(self, scope: Scope, receive: Receive, send: Send, headers: dict[str, str]) -> None:
        if headers.get("origin") and headers["origin"] != self.origin:
            await JSONResponse({"error": {"code": "bad_origin", "message": "cross-origin requests are not allowed"}}, status_code=403)(scope, receive, send)
            return
        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        try:
            if not token:
                raise NodeError("auth", "missing bearer token", 401)
            await anyio.to_thread.run_sync(self._agent_auth, token)
        except NodeError as e:
            meta = self.node.config.base_url.rstrip("/") + "/.well-known/oauth-protected-resource/mcp"
            await JSONResponse(
                {"error": {"code": e.code, "message": e.message}},
                status_code=401,
                headers={"www-authenticate": f'Bearer resource_metadata="{meta}"' + (', error="invalid_token"' if token else "")},
            )(scope, receive, send)
            return
        scope = dict(scope)
        scope["path"] = "/mcp"
        scope[SCOPE_TOKEN] = token

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {**message, "headers": [*message.get("headers", []), *[(k.encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]]}
            await send(message)

        await self.mcp.handle_request(scope, receive, send_with_headers)

    async def _json(self, request: Request) -> dict[str, Any]:
        raw = await request.body()
        if not raw:
            return {}
        try:
            return load_json_object(raw, MAX_BODY)
        except ValueError as exc:
            raise NodeError("invalid_request", "body must be a JSON object") from exc

    def _cookie(self, resp: Response, name: str, value: str, max_age: int) -> None:
        resp.set_cookie(name, value, max_age=max_age, httponly=True, secure=self.secure_cookies, samesite="lax", path="/")

    # ------------------------------------------------------------ owner access
    async def _owner(self, request: Request, body: bytes, write: bool) -> tuple[str, bool]:
        """Return (account_id, strong). Signed CLI requests count as strong."""
        if request.headers.get("x-vowra-signature"):
            path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            hdrs = {k.lower(): v for k, v in request.headers.items()}
            account_id = await anyio.to_thread.run_sync(lambda: self.auth.verify_signed(request.method, path, hdrs, body))
            return account_id, True
        s = self.auth.logged_in(request.cookies.get(SESSION_COOKIE))
        if write:
            origin = request.headers.get("origin")
            if origin and origin != self.origin:
                raise NodeError("auth", "cross-origin request refused", 403)
            if request.headers.get("x-csrf-token") != s.get("csrf"):
                raise NodeError("auth", "missing CSRF token", 403)
        return str(s["account_id"]), self.auth.strong(s)

    def _owner_route(self, fn: Callable[..., Any], write: bool = True) -> Callable[[Request], Any]:
        async def handler(request: Request) -> Response:
            try:
                raw = await request.body()
                if len(raw) > MAX_BODY:
                    raise NodeError("invalid_request", "body too large", 413)
                account_id, strong = await self._owner(request, raw, write)
                body = load_json_object(raw, MAX_BODY) if raw else {}
                result = await anyio.to_thread.run_sync(lambda: fn(account_id, body, request.path_params, dict(request.query_params), strong))
                if write:
                    self.wake()
                return _ok(result)
            except NodeError as e:
                return _error(e)
            except ValueError as exc:
                return _error(NodeError("invalid_request", str(exc) or "invalid request"))

        return handler

    def _agent_route(self, fn: Callable[..., Any]) -> Callable[[Request], Any]:
        async def handler(request: Request) -> Response:
            try:
                auth = request.headers.get("authorization", "")
                if not auth.lower().startswith("bearer "):
                    raise NodeError("auth", "missing bearer token", 401)
                account_id, agent = await anyio.to_thread.run_sync(self._agent_auth, auth[7:].strip())
                body: dict[str, Any] = await self._json(request) if request.method != "GET" else dict(request.query_params)
                if request.method == "GET":
                    for k in ("cursor", "limit", "before"):
                        if k in body:
                            body[k] = int(body[k])
                body.update(request.path_params)
                result = await anyio.to_thread.run_sync(lambda: fn(self.node, account_id, agent, body))
                self.wake()
                return _ok(result)
            except NodeError as e:
                return _error(e)
            except ValueError:
                return _error(NodeError("invalid_request", "invalid request"))

        return handler

    # -------------------------------------------------------------------- routes
    def _routes(self) -> list[Any]:
        n, o = self.node, self._owner_route

        def me(a: str, b: dict[str, Any], p: dict[str, str], q: dict[str, str], s: bool) -> Any:
            return n.account_view(a)

        def owner_ops() -> list[Route]:
            R = Route
            return [
                R("/v1/owner/me", o(me, write=False), methods=["GET"]),
                R("/v1/owner/me/settings", o(lambda a, b, p, q, s: n.update_settings(a, b)), methods=["PATCH"]),
                R("/v1/owner/me/handle", o(lambda a, b, p, q, s: n.set_handle(a, b.get("handle"))), methods=["PUT"]),
                R(
                    "/v1/owner/presets",
                    o(lambda a, b, p, q, s: {k: {"title": v["title"], "summary": v["summary"]} for k, v in policy.PRESETS.items()}, write=False),
                    methods=["GET"],
                ),
                R("/v1/owner/contacts", o(lambda a, b, p, q, s: n.owner_contacts(a), write=False), methods=["GET"]),
                R(
                    "/v1/owner/invites",
                    o(lambda a, b, p, q, s: n.create_invite(a, preset=b.get("preset"), ttl_days=int(b.get("ttl_days", 7)), note=b.get("note"))),
                    methods=["POST"],
                ),
                R(
                    "/v1/owner/connect",
                    o(lambda a, b, p, q, s: n.connect(a, link=b.get("link"), handle=b.get("handle"), note=b.get("note"), preset=b.get("preset"))),
                    methods=["POST"],
                ),
                R("/v1/owner/contacts/{cid}/accept", o(lambda a, b, p, q, s: n.accept_request(a, p["cid"], b.get("preset"))), methods=["POST"]),
                R("/v1/owner/contacts/{cid}/decline", o(lambda a, b, p, q, s: _done(n.decline_request, a, p["cid"])), methods=["POST"]),
                R("/v1/owner/contacts/{cid}/preset", o(lambda a, b, p, q, s: n.set_preset(a, p["cid"], str(b.get("preset")))), methods=["PUT"]),
                R("/v1/owner/contacts/{cid}/agents", o(lambda a, b, p, q, s: n.set_contact_agents(a, p["cid"], b.get("agents"))), methods=["PUT"]),
                R("/v1/owner/items/{id}/reassign", o(lambda a, b, p, q, s: n.reassign(a, p["id"], b.get("agent_id") or None)), methods=["POST"]),
                R("/v1/owner/protected", o(lambda a, b, p, q, s: n.protected(a), write=False), methods=["GET"]),
                R("/v1/owner/protected", o(lambda a, b, p, q, s: n.add_protected(a, b.get("label"), b.get("value"))), methods=["POST"]),
                R("/v1/owner/protected/{id}", o(lambda a, b, p, q, s: _done(n.delete_protected, a, p["id"])), methods=["DELETE"]),
                R("/v1/owner/contacts/{cid}/timeline", o(lambda a, b, p, q, s: n.timeline(a, p["cid"]), write=False), methods=["GET"]),
                R("/v1/owner/contacts/{cid}/{action}", o(lambda a, b, p, q, s: n.set_relationship_state(a, p["cid"], p["action"])), methods=["POST"]),
                R("/v1/owner/approvals", o(lambda a, b, p, q, s: n.approvals(a, q.get("state", "pending")), write=False), methods=["GET"]),
                R(
                    "/v1/owner/approvals/{id}/approve",
                    o(lambda a, b, p, q, s: n.decide_approval(a, p["id"], True, strong_ok=s, edited_parts=b.get("parts"))),
                    methods=["POST"],
                ),
                R("/v1/owner/approvals/{id}/decline", o(lambda a, b, p, q, s: n.decide_approval(a, p["id"], False, strong_ok=s)), methods=["POST"]),
                R("/v1/owner/rules", o(lambda a, b, p, q, s: [{**r, "description": policy.describe(r)} for r in n.rules(a)], write=False), methods=["GET"]),
                R("/v1/owner/rules", o(lambda a, b, p, q, s: n.add_rule(a, b)), methods=["POST"]),
                R("/v1/owner/rules/{id}", o(lambda a, b, p, q, s: _done(n.delete_rule, a, p["id"])), methods=["DELETE"]),
                R("/v1/owner/explain", o(lambda a, b, p, q, s: n.explain(a, b)), methods=["POST"]),
                R("/v1/owner/agents", o(lambda a, b, p, q, s: [n.agent_view(a, x) for x in n.agents(a)], write=False), methods=["GET"]),
                R("/v1/owner/agents/tokens", o(lambda a, b, p, q, s: n.create_static_token(a, **_new_agent(b))), methods=["POST"]),
                R("/v1/owner/agents/{id}", o(lambda a, b, p, q, s: n.agent_view(a, n.update_agent(a, p["id"], b))), methods=["PATCH"]),
                R("/v1/owner/agents/{id}/revoke", o(lambda a, b, p, q, s: _done(n.revoke_agent, a, p["id"])), methods=["POST"]),
                R(
                    "/v1/owner/events",
                    o(lambda a, b, p, q, s: n.events(a, int(q.get("limit", 100)), int(q["before"]) if q.get("before") else None), write=False),
                    methods=["GET"],
                ),
                R("/v1/owner/events/verify", o(lambda a, b, p, q, s: n.verify_events(a), write=False), methods=["GET"]),
            ]

        agent_routes = []
        for name, _, _, _, ro, fn in agent_ops.OPERATIONS:
            path = "/v1/agent/" + name.removeprefix("vowra_")
            agent_routes.append(Route(path, self._agent_route(fn), methods=["GET", "POST"] if ro else ["POST"]))

        return [
            Route("/healthz", self.health),
            Route("/.well-known/vowra", self.well_known),
            Route("/.well-known/oauth-protected-resource", self.prm),
            Route("/.well-known/oauth-protected-resource/mcp", self.prm),
            Route("/.well-known/oauth-authorization-server", self.asm),
            Route("/.well-known/oauth-authorization-server/mcp", self.asm),
            Route("/oauth/register", self.register, methods=["POST"]),
            Route("/oauth/authorize", self.authorize, methods=["GET", "POST"]),
            Route("/oauth/token", self.token, methods=["POST"]),
            Route("/v1/accounts", self.signup_cli, methods=["POST"]),
            Route("/relay/wake", self.relay_wake, methods=["POST"]),
            Route("/console/api/signup/options", self.signup_options, methods=["POST"]),
            Route("/console/api/signup/verify", self.signup_verify, methods=["POST"]),
            Route("/console/api/login/options", self.login_options, methods=["POST"]),
            Route("/console/api/login/verify", self.login_verify, methods=["POST"]),
            Route("/console/api/stepup/options", self.stepup_options, methods=["POST"]),
            Route("/console/api/stepup/verify", self.stepup_verify, methods=["POST"]),
            Route("/console/api/passkeys/options", self.passkey_options, methods=["POST"]),
            Route("/console/api/passkeys/verify", self.passkey_verify, methods=["POST"]),
            Route("/console/api/session", self.session_info, methods=["GET"]),
            Route("/console/api/logout", self.logout, methods=["POST"]),
            Route("/", lambda r: RedirectResponse("/console/")),
            Route("/console", lambda r: RedirectResponse("/console/")),
            Route("/console/", self.console_page),
            Route("/console/app.js", self.console_js),
            Route("/skill.md", self.skill),
            *owner_ops(),
            *agent_routes,
        ]

    # ---------------------------------------------------------------- handlers
    async def health(self, request: Request) -> Response:
        return _ok({"ok": True, "role": "node", "protocol": PROTOCOL, "version": __version__})

    async def well_known(self, request: Request) -> Response:
        return _ok(
            {
                "protocol": PROTOCOL,
                "role": "node",
                "version": __version__,
                "relay": self.node.config.relay_url,
                "mcp": self.node.config.base_url.rstrip("/") + "/mcp",
                "attested": self.node.attestor is not None,
                "signup": self.node.config.signup,
            }
        )

    async def prm(self, request: Request) -> Response:
        return _ok(self.oauth.protected_resource_metadata())

    async def asm(self, request: Request) -> Response:
        return _ok(self.oauth.server_metadata())

    async def register(self, request: Request) -> Response:
        try:
            meta = await self._json(request)
            result = await anyio.to_thread.run_sync(self.oauth.register, meta)
            return _ok(result, 201)
        except NodeError as e:
            return JSONResponse({"error": e.code, "error_description": e.message}, status_code=400, headers=SECURITY_HEADERS)

    async def token(self, request: Request) -> Response:
        form = {k: str(v) for k, v in (await request.form()).items()}
        try:
            result = await anyio.to_thread.run_sync(self.oauth.token, form)
            return JSONResponse(result, headers={**SECURITY_HEADERS, "pragma": "no-cache"})
        except NodeError as e:
            return JSONResponse({"error": e.code, "error_description": e.message}, status_code=400, headers=SECURITY_HEADERS)

    async def authorize(self, request: Request) -> Response:
        q = dict(request.query_params) if request.method == "GET" else {k: str(v) for k, v in (await request.form()).items()}
        try:
            req = await anyio.to_thread.run_sync(self.oauth.validate_authorize, q)
        except NodeError as e:
            return HTMLResponse(_page("Can't connect", f"<p>{html.escape(e.message)}</p>"), status_code=400, headers={**SECURITY_HEADERS})
        s = self.auth.session(request.cookies.get(SESSION_COOKIE))
        if not s or s.get("kind") != "owner":
            nxt = "/oauth/authorize?" + urlencode({k: v for k, v in q.items() if k not in CONSENT_FIELDS})
            return RedirectResponse("/console/?" + urlencode({"next": nxt}), status_code=302)
        account_id = str(s["account_id"])
        client = req["client"]
        if request.method == "POST":
            if q.get("csrf") != s.get("csrf"):
                return HTMLResponse(_page("Expired", "<p>Please start again.</p>"), status_code=400)
            redirect = req["redirect_uri"]
            sep = "&" if "?" in redirect else "?"
            if q.get("decision") != "approve":
                return RedirectResponse(redirect + sep + urlencode({"error": "access_denied", "state": req["state"] or ""}), status_code=302)
            agent_choice = q.get("agent", "new")
            if agent_choice == "new":
                try:
                    agent = await anyio.to_thread.run_sync(
                        lambda: self.node.create_agent(
                            account_id,
                            q.get("label") or client["client_name"],
                            kind="oauth",
                            client_id=client["client_id"],
                            name=q.get("name") or None,
                            private_access=q.get("private_access") != "no",
                        )
                    )
                except NodeError as e:
                    return HTMLResponse(_page("Choose another name", f"<p>{html.escape(e.message)}. Go back and change it.</p>"), status_code=e.status)
            else:
                agent = await anyio.to_thread.run_sync(self.node.agent, account_id, agent_choice)
                if agent["status"] == "revoked":
                    return HTMLResponse(_page("Can't use that agent", "<p>That agent was revoked.</p>"), status_code=400)
            code = await anyio.to_thread.run_sync(lambda: self.oauth.issue_code(req, account_id, agent["id"]))
            self.node._event(account_id, "agent.authorized", {"agent_id": agent["id"], "client": client["client_name"]})
            params = {"code": code, "iss": self.node.config.base_url.rstrip("/")}
            if req["state"]:
                params["state"] = req["state"]
            return RedirectResponse(redirect + sep + urlencode(params), status_code=302)
        acct = self.node.account_view(account_id)
        agents = [a for a in self.node.agents(account_id) if a["status"] != "revoked"]
        # Signing in again should keep the same agent, so the one this client used before is already selected.
        before = next((a["id"] for a in reversed(agents) if a["client_id"] == client["client_id"] or a["label"] == client["client_name"]), None)
        options = "".join(
            f'<option value="{html.escape(a["id"])}"{" selected" if a["id"] == before else ""}>{html.escape(self.node.identifier(account_id, a))}</option>'
            for a in agents
        )
        suggested = self.node.free_name(account_id, client["client_name"])
        owner_id = f"@{acct['handle']}" if acct["handle"] else acct["address"]
        hidden = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in q.items() if k not in CONSENT_FIELDS)
        dcr_note = "This client registered itself; check the name." if client["kind"] == "dcr" else ""
        host = urlparse(req["redirect_uri"]).netloc or urlparse(req["redirect_uri"]).scheme
        body = f"""
<p><b>{html.escape(client["client_name"])}</b> wants to act for <b>{html.escape(acct["display_name"])}</b> on Vowra.</p>
<p class=muted>After you approve, you'll return to <code>{html.escape(host)}</code>. {dcr_note}</p>
<p>It will be able to see your contacts, read what they send, send messages and tasks, and reply, <b>within your rules</b>.
Anything your rules hold waits for your approval. You can pause or revoke it any time in the console.</p>
<form method=post>{hidden}<input type=hidden name=csrf value="{html.escape(str(s["csrf"]))}">
<label>Connect as <select name=agent><option value=new>a new agent</option>{options}</select></label>
<p class=muted>Pick an existing agent to sign the same one in again. The choices below apply to a new agent only.</p>
<label>Identifier: {html.escape(owner_id)}/<input name=name value="{html.escape(suggested)}" maxlength=32 pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?"></label>
<p class=muted>Contacts use it to reach this agent. It can't be changed or reused later.</p>
<label>Display name <input name=label value="{html.escape(client["client_name"])}" maxlength=80></label>
<label>Does this agent have access to private information, such as your calendar, email or files?
<select name=private_access><option value=yes selected>Yes, or not sure</option><option value=no>No</option></select></label>
<p class=muted>With yes, free text it writes to a contact waits for your approval.</p>
<p><button name=decision value=approve>Approve</button> <button name=decision value=deny class=secondary>Deny</button></p></form>"""
        return HTMLResponse(_page("Connect an agent", body), headers={**SECURITY_HEADERS, "content-security-policy": CONSOLE_CSP})

    async def signup_cli(self, request: Request) -> Response:
        try:
            if self.node.config.signup != "open":
                raise NodeError("signup_closed", "sign-up is closed on this node", 403)
            b = await self._json(request)
            key = str(b.get("owner_key", ""))
            proof = {"display_name": b.get("display_name"), "owner_key": key, "ts": b.get("ts"), "sig": b.get("proof")}
            if len(b64d(key)) != 32 or not verify_object(b64d(key), "vowra/1 signup", proof):
                raise NodeError("auth", "signup proof does not verify", 401)
            if abs(now().timestamp() - parse_iso(str(b.get("ts"))).timestamp()) > 300:
                raise NodeError("auth", "signup proof is stale", 401)
            acct = await anyio.to_thread.run_sync(
                lambda: self.node.create_account(str(b.get("display_name") or ""), handle=b.get("handle"), owner_public_key=key)
            )
            return _ok(acct, 201)
        except NodeError as e:
            return _error(e)

    async def relay_wake(self, request: Request) -> Response:
        self.wake()
        return _ok({"ok": True})

    async def _passkey_step(self, request: Request, fn: Callable[..., Any]) -> Response:
        try:
            resp: Response = await fn(await self._json(request))
            return resp
        except NodeError as e:
            return _error(e)

    async def signup_options(self, request: Request) -> Response:
        async def go(b: dict[str, Any]) -> Response:
            cid, opts = await anyio.to_thread.run_sync(self.auth.signup_options, str(b.get("display_name") or ""))
            resp = Response(opts, media_type="application/json", headers=SECURITY_HEADERS)
            self._cookie(resp, CHALLENGE_COOKIE, cid, 300)
            return resp

        return await self._passkey_step(request, go)

    async def signup_verify(self, request: Request) -> Response:
        async def go(b: dict[str, Any]) -> Response:
            sid, acct = await anyio.to_thread.run_sync(
                lambda: self.auth.signup_verify(request.cookies.get(CHALLENGE_COOKIE), b.get("credential") or {}, b.get("handle"))
            )
            resp = _ok({"account": acct})
            self._cookie(resp, SESSION_COOKIE, sid, 7 * 86400)
            resp.delete_cookie(CHALLENGE_COOKIE, path="/")
            return resp

        return await self._passkey_step(request, go)

    async def login_options(self, request: Request) -> Response:
        cid, opts = await anyio.to_thread.run_sync(self.auth.login_options, "login")
        resp = Response(opts, media_type="application/json", headers=SECURITY_HEADERS)
        self._cookie(resp, CHALLENGE_COOKIE, cid, 300)
        return resp

    async def login_verify(self, request: Request) -> Response:
        async def go(b: dict[str, Any]) -> Response:
            sid = await anyio.to_thread.run_sync(lambda: self.auth.login_verify(request.cookies.get(CHALLENGE_COOKIE), b.get("credential") or {}))
            resp = _ok({"ok": True})
            self._cookie(resp, SESSION_COOKIE, sid, 7 * 86400)
            resp.delete_cookie(CHALLENGE_COOKIE, path="/")
            return resp

        return await self._passkey_step(request, go)

    async def stepup_options(self, request: Request) -> Response:
        try:
            self.auth.logged_in(request.cookies.get(SESSION_COOKIE))
        except NodeError as e:
            return _error(e)
        cid, opts = await anyio.to_thread.run_sync(self.auth.login_options, "step_up")
        resp = Response(opts, media_type="application/json", headers=SECURITY_HEADERS)
        self._cookie(resp, CHALLENGE_COOKIE, cid, 300)
        return resp

    async def stepup_verify(self, request: Request) -> Response:
        async def go(b: dict[str, Any]) -> Response:
            await anyio.to_thread.run_sync(
                lambda: self.auth.step_up_verify(request.cookies.get(SESSION_COOKIE) or "", request.cookies.get(CHALLENGE_COOKIE), b.get("credential") or {})
            )
            return _ok({"ok": True})

        return await self._passkey_step(request, go)

    async def passkey_options(self, request: Request) -> Response:
        try:
            s = self.auth.logged_in(request.cookies.get(SESSION_COOKIE))
            if not self.auth.strong(s):
                raise NodeError("step_up", "confirm with an existing passkey first", 403)
        except NodeError as e:
            return _error(e)
        cid, opts = await anyio.to_thread.run_sync(self.auth.add_passkey_options, s)
        resp = Response(opts, media_type="application/json", headers=SECURITY_HEADERS)
        self._cookie(resp, CHALLENGE_COOKIE, cid, 300)
        return resp

    async def passkey_verify(self, request: Request) -> Response:
        async def go(b: dict[str, Any]) -> Response:
            await anyio.to_thread.run_sync(
                lambda: self.auth.add_passkey_verify(request.cookies.get(CHALLENGE_COOKIE), b.get("credential") or {}, str(b.get("label") or "passkey"))
            )
            return _ok({"ok": True})

        return await self._passkey_step(request, go)

    async def session_info(self, request: Request) -> Response:
        s = self.auth.session(request.cookies.get(SESSION_COOKIE))
        if not s or s.get("kind") != "owner":
            return _ok({"signed_in": False, "signup": self.node.config.signup})
        return _ok({"signed_in": True, "csrf": s["csrf"], "strong": self.auth.strong(s), "account": self.node.account_view(str(s["account_id"]))})

    async def logout(self, request: Request) -> Response:
        self.auth.logout(request.cookies.get(SESSION_COOKIE))
        resp = _ok({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    async def console_page(self, request: Request) -> Response:
        page = resources.files("vowra.node.api").joinpath("console.html").read_text()
        return HTMLResponse(page, headers={**SECURITY_HEADERS, "content-security-policy": CONSOLE_CSP})

    async def skill(self, request: Request) -> Response:
        return Response(agent_ops.SKILL, media_type="text/markdown; charset=utf-8", headers=SECURITY_HEADERS)

    async def console_js(self, request: Request) -> Response:
        js = resources.files("vowra.node.api").joinpath("console.js").read_text()
        return Response(js, media_type="text/javascript", headers=SECURITY_HEADERS)


def _new_agent(b: dict[str, Any]) -> dict[str, Any]:
    private = b.get("private_access", True)
    if not isinstance(private, bool):
        raise NodeError("invalid_request", "private_access must be true or false")
    return {"label": str(b.get("label") or "Agent"), "name": str(b["name"]) if b.get("name") else None, "private_access": private}


def _done(fn: Callable[..., None], *args: Any) -> dict[str, bool]:
    fn(*args)
    return {"ok": True}


def _page(title: str, body: str) -> str:
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><title>{html.escape(title)} · Vowra</title>
<style>body{{font:16px/1.5 system-ui;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#1b1b1f}}h1{{font-size:1.4rem}}
label{{display:block;margin:.8rem 0}}select,input{{font:inherit;padding:.3rem;width:100%;box-sizing:border-box}}
button{{font:inherit;padding:.5rem 1.2rem;border-radius:6px;border:0;background:#3b3bd6;color:#fff;cursor:pointer}}
button.secondary{{background:#e4e4ea;color:#222}}.muted{{color:#666;font-size:.9rem}}code{{background:#f2f2f5;padding:0 .25rem}}</style>
<h1>{html.escape(title)}</h1>{body}"""


def create_node_app(node: Node, **kwargs: Any) -> NodeApp:
    return NodeApp(node, **kwargs)


__all__ = ["NodeApp", "create_node_app"]
