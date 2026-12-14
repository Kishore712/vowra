"""HTTP API. Three audiences, three kinds of
authentication:

* agents: a bearer connection token, plus a request signature for SDK agents;
* owners: every request signed with the owner's root key (the v0.1 stand-in
  for a passkey), with a timestamp and a single-use nonce;
* anyone: contracts, service keys and the log, which are public.

The app is a plain ASGI callable. Every request is checked for Host and Origin
(DNS-rebinding defence), the body is capped, and only JSON is accepted.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import Message, Receive, Scope, Send

from vowra.app import Vowra
from vowra.crypto.keys import verify_ed25519
from vowra.gateway.gateway import InvokeRequest
from vowra.http.jsonable import jsonable
from vowra.http.signing import (
    HEADER_NONCE,
    HEADER_OWNER,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    SIGNATURE_WINDOW,
    registration_message,
    signing_message,
)
from vowra.identity.identity import AuthenticatedAgent
from vowra.mcp.tools import SCOPE_TOKEN, build_mcp_server
from vowra.model import Owner
from vowra.util.clock import parse_time
from vowra.util.errors import VowraError, invalid

log = logging.getLogger("vowra.http")

MAX_BODY_BYTES = 64 * 1024
LOOPBACK_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*", "127.0.0.1", "localhost", "[::1]")
_NONCE = re.compile(r"^[a-f0-9]{32}$")
_BEARER = re.compile(r"^Bearer\s+(\S+)$")


@dataclass
class Ctx:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    raw_body: bytes
    body: dict[str, Any]
    params: dict[str, str]

    def q(self, key: str) -> str | None:
        v = parse_qs(self.query).get(key)
        return v[0] if v else None


Handler = Callable[[Ctx], Any]


@dataclass
class _Route:
    method: str
    pattern: re.Pattern[str]
    keys: list[str]
    handler: Handler


@dataclass
class Router:
    routes: list[_Route] = field(default_factory=list)

    def add(self, method: str, path: str, handler: Handler) -> None:
        keys: list[str] = []

        def repl(m: re.Match[str]) -> str:
            keys.append(m.group(1))
            return "([A-Za-z0-9_-]+)"

        self.routes.append(_Route(method, re.compile("^" + re.sub(r":([a-zA-Z_]+)", repl, path) + "$"), keys, handler))

    def match(self, method: str, path: str) -> tuple[_Route, dict[str, str]] | str | None:
        path_matched = False
        for r in self.routes:
            m = r.pattern.match(path)
            if not m:
                continue
            path_matched = True
            if r.method == method:
                return r, dict(zip(r.keys, m.groups(), strict=True))
        return "method" if path_matched else None


@dataclass(frozen=True)
class HttpOptions:
    #: Seconds between lapse sweeps and effect reconciliation; 0 disables.
    maintenance_interval: float = 30.0
    #: Accepted Host header values ("host:*" allows any port). Empty disables the check.
    allowed_hosts: tuple[str, ...] = LOOPBACK_HOSTS
    #: Accepted Origin header values. Requests without an Origin are allowed.
    allowed_origins: tuple[str, ...] = ()


class VowraHttpApp:
    def __init__(self, app: Vowra, opts: HttpOptions | None = None) -> None:
        self.app = app
        self.opts = opts or HttpOptions()
        self.router = self._routes()
        self.mcp_manager = StreamableHTTPSessionManager(
            build_mcp_server(app, self._authenticate_hosted),
            stateless=True,
            json_response=True,
            # Host and Origin are already checked for every request in __call__.
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        self._mcp_running = False

    # ---------------------------------------------------------------- ASGI

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        try:
            self._check_host_and_origin(headers)
            raw = await _read_body(receive)
            path = scope["path"]
            if path in ("/mcp", "/mcp/"):
                await self._handle_mcp(scope, headers, raw, send)
                return
            out = self._dispatch(scope["method"], path, scope.get("query_string", b"").decode("latin-1"), headers, raw)
            await _send_json(send, 200, jsonable(out if out is not None else {}))
        except VowraError as e:
            await _send_json(send, e.status, {"error": {"code": e.code, "message": e.message}})
        except _MethodNotAllowed:
            await _send_json(send, 405, {"error": {"code": "invalid_request", "message": "method not allowed"}})
        except Exception:
            log.exception("request failed")
            await _send_json(send, 500, {"error": {"code": "internal", "message": "internal error"}})

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        """Runs the MCP session manager and the maintenance loop."""
        async with self.mcp_manager.run():
            self._mcp_running = True
            task = asyncio.create_task(self._maintenance()) if self.opts.maintenance_interval > 0 else None
            try:
                yield
            finally:
                self._mcp_running = False
                if task:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        msg = await receive()
        assert msg["type"] == "lifespan.startup"
        async with self.running():
            await send({"type": "lifespan.startup.complete"})
            msg = await receive()
        await send({"type": "lifespan.shutdown.complete"})

    async def _maintenance(self) -> None:
        while True:
            await asyncio.sleep(self.opts.maintenance_interval)
            self.maintain()

    def maintain(self) -> None:
        try:
            self.app.gateway.sweep()
            self.app.executor.reconcile_unknown(lambda e: [e.owner_id])
        except Exception:
            log.exception("maintenance failed")

    def _check_host_and_origin(self, headers: dict[str, str]) -> None:
        if self.opts.allowed_hosts and not _allowed(headers.get("host", ""), self.opts.allowed_hosts):
            raise VowraError("not_permitted", "host not allowed")
        origin = headers.get("origin")
        if origin and not _allowed(origin, self.opts.allowed_origins):
            raise VowraError("not_permitted", "origin not allowed")

    # ------------------------------------------------------------------ MCP

    def _authenticate_hosted(self, token: str) -> AuthenticatedAgent:
        a = self.app.identity.authenticate_connection(token)
        if a.agent.kind == "sdk":
            raise VowraError("auth", "SDK agents use the signed HTTP API")
        return a

    async def _handle_mcp(self, scope: Scope, headers: dict[str, str], raw: bytes, send: Send) -> None:
        if not self._mcp_running:
            raise VowraError("internal", "MCP is not running")
        # Authenticate before touching MCP at all: a bad token never reaches a tool.
        token = _bearer(headers)
        self._authenticate_hosted(token)
        scope = dict(scope)
        scope["path"] = "/mcp"
        scope[SCOPE_TOKEN] = token
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {**message, "headers": [*message.get("headers", []), *_SECURITY_HEADERS]}
            await send(message)

        await self.mcp_manager.handle_request(scope, replay, send_with_headers)

    # ------------------------------------------------------------------ REST

    def _dispatch(self, method: str, path: str, query: str, headers: dict[str, str], raw: bytes) -> Any:
        m = self.router.match(method, path)
        if m is None:
            raise VowraError("not_found", "no such endpoint")
        if isinstance(m, str):
            raise _MethodNotAllowed()
        route, params = m
        body: dict[str, Any] = {}
        if raw:
            if not headers.get("content-type", "").startswith("application/json"):
                raise invalid("body must be application/json")
            try:
                parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
            except (UnicodeDecodeError, ValueError):
                raise invalid("malformed JSON") from None
            if not isinstance(parsed, dict):
                raise invalid("body must be a JSON object")
            body = parsed
        return route.handler(Ctx(method, path, query, headers, raw, body, params))

    def _owner(self, h: Callable[[Owner, Ctx], Any]) -> Handler:
        return lambda ctx: h(self._authenticate_owner(ctx), ctx)

    def _agent(self, h: Callable[[AuthenticatedAgent, Ctx], Any]) -> Handler:
        return lambda ctx: h(self._authenticate_agent(ctx), ctx)

    def _authenticate_owner(self, ctx: Ctx) -> Owner:
        owner_id = ctx.headers.get(HEADER_OWNER)
        o = self.app.identity.find_owner(owner_id) if owner_id else None
        if o is None:
            raise VowraError("auth", "unknown owner")
        self._verify_signed_request(ctx, f"owner:{o.id}", o.public_key_hex)
        return o

    def _authenticate_agent(self, ctx: Ctx) -> AuthenticatedAgent:
        a = self.app.identity.authenticate_connection(_bearer(ctx.headers))
        # SDK agents hold a key: every request must also carry their signature.
        if a.agent.kind == "sdk":
            assert a.agent.public_key_hex is not None
            self._verify_signed_request(ctx, f"agent:{a.agent.id}", a.agent.public_key_hex)
        return a

    def _verify_signed_request(self, ctx: Ctx, scope: str, public_key_hex: str) -> None:
        ts, nonce, sig = ctx.headers.get(HEADER_TIMESTAMP), ctx.headers.get(HEADER_NONCE), ctx.headers.get(HEADER_SIGNATURE)
        if not ts or not nonce or not sig:
            raise VowraError("auth", "request signature missing")
        now = self.app.clock.now()
        try:
            at = parse_time(ts)
        except ValueError:
            raise VowraError("auth", "request timestamp outside the allowed window") from None
        if abs(now - at) > SIGNATURE_WINDOW:
            raise VowraError("auth", "request timestamp outside the allowed window")
        if not _NONCE.match(nonce):
            raise VowraError("auth", "bad nonce")
        target = ctx.path + (f"?{ctx.query}" if ctx.query else "")
        if not verify_ed25519(public_key_hex, signing_message(ctx.method, target, ts, nonce, ctx.raw_body), sig):
            raise VowraError("auth", "request signature invalid")
        # The nonce is consumed only after the signature checks, so nobody can burn another signer's nonces.
        if not self.app.db.use_nonce(scope, nonce, now):
            raise VowraError("auth", "replayed request")

    def _routes(self) -> Router:
        r = Router()
        app, c, gw = self.app, self.app.console, self.app.gateway
        own, agent = self._owner, self._agent

        # public
        r.add("GET", "/healthz", lambda _: {"ok": True})
        r.add("GET", "/v1/contracts", lambda _: [
            {"id": k.id, "description": k.description, "digest": k.digest, "ops": list(k.ops)} for k in app.contracts.values()
        ])  # fmt: skip
        r.add("GET", "/v1/service-keys", lambda _: {**app.identity.service_public_keys(), "log_origin": app.log.origin})
        r.add("GET", "/v1/log/checkpoint", lambda _: app.log.checkpoint())

        def consistency(ctx: Ctx) -> Any:
            size = app.log.size()
            frm, to = _int_q(ctx, "from", 0), _int_q(ctx, "to", size)
            if to > size or frm > to:
                raise invalid("bad range")
            return {"from": frm, "to": to, "proof": app.log.consistency(frm, to)}

        r.add("GET", "/v1/log/consistency", consistency)

        # owner
        def register(ctx: Ctx) -> Any:
            name, pub, proof = _str(ctx.body, "display_name"), _str(ctx.body, "public_key_hex"), _str(ctx.body, "proof")
            if not verify_ed25519(pub, registration_message(name, pub), proof):
                raise VowraError("auth", "proof of key possession failed")
            return c.register_owner(name, pub)

        r.add("POST", "/v1/owners", register)
        r.add(
            "GET", "/v1/owner/me", own(lambda o, _: {"id": o.id, "display_name": o.display_name, "coalition_budgets": o.coalition_budgets})
        )
        r.add(
            "PUT",
            "/v1/owner/coalition-budgets",
            own(lambda o, x: c.set_coalition_budget(o.id, _str(x.body, "data_class"), x.body.get("budget"))["coalition_budgets"]),
        )
        r.add("POST", "/v1/owner/agents", own(lambda o, x: c.create_agent(
            o.id, _opt_str(x.body, "label") or "agent", "sdk" if x.body.get("kind") == "sdk" else "hosted",
            _opt_str(x.body, "public_key_hex"))))  # fmt: skip
        r.add("GET", "/v1/owner/agents", own(lambda o, _: c.agents(o.id)))
        r.add("POST", "/v1/owner/agents/:id/revoke", own(lambda o, x: _ack(c.revoke_agent, o.id, x.params["id"], "revoked")))
        r.add("POST", "/v1/owner/agents/:id/connections", own(lambda o, x: c.create_connection(o.id, x.params["id"])))
        r.add("POST", "/v1/owner/mandates", own(lambda o, x: c.register_mandate(o.id, _str(x.body, "token"))))
        r.add("GET", "/v1/owner/mandates", own(lambda o, _: c.mandates(o.id)))
        r.add("POST", "/v1/owner/mandates/:id/revoke", own(lambda o, x: _ack(c.revoke_mandate, o.id, x.params["id"], "revoked")))
        r.add(
            "POST",
            "/v1/owner/invitations",
            own(lambda o, x: c.create_invitation(o.id, _str_list(x.body, "contracts"), _int_body(x.body, "ttl_days", 7))),
        )
        r.add("POST", "/v1/owner/invitations/accept", own(lambda o, x: c.accept_invitation(o.id, _str(x.body, "token"))))
        r.add("GET", "/v1/owner/contacts", own(lambda o, _: c.contacts(o.id)))
        r.add("POST", "/v1/owner/contacts/:pid/end", own(lambda o, x: _ack(c.end_relationship, o.id, x.params["pid"], "ended")))
        r.add("POST", "/v1/owner/grants", own(lambda o, x: c.grant(
            o.id, contact=_str(x.body, "contact"), contract=_str(x.body, "contract"), ops=_str_list(x.body, "ops"),
            budgets=x.body.get("budgets") or {}, rate_limit_per_hour=_int_body(x.body, "rate_limit_per_hour", 60),
            auto_release_max_bits=x.body.get("auto_release_max_bits"))))  # fmt: skip
        r.add("GET", "/v1/owner/grants", own(lambda o, _: c.grants(o.id)))
        r.add("POST", "/v1/owner/grants/:id/revoke", own(lambda o, x: _ack(c.revoke_grant, o.id, x.params["id"], "revoked")))
        r.add("POST", "/v1/owner/norms", own(lambda o, x: c.add_deny_norm(o.id, _str(x.body, "data_class"))))

        def calendar(o: Owner, x: Ctx) -> Any:
            busy = x.body.get("busy", [])
            if app.calendar.is_connected(o.id):
                c.set_busy(o.id, busy)
            else:
                c.connect_calendar(o.id, busy)
            return {"connected": True, "busy": len(busy)}

        r.add("PUT", "/v1/owner/calendar", own(calendar))
        r.add("GET", "/v1/owner/calendar/events", own(lambda o, _: c.calendar_events(o.id)))
        r.add("GET", "/v1/owner/consents", own(lambda o, _: c.pending_consents(o.id)))

        def approve(o: Owner, x: Ctx) -> Any:
            ix, effects = c.approve_consent(o.id, x.params["id"], _str(x.body, "signature"))
            return {"interaction": ix.view_for(o.id), "effects": effects}

        r.add("POST", "/v1/owner/consents/:id/approve", own(approve))
        r.add("POST", "/v1/owner/consents/:id/decline", own(lambda o, x: c.decline_consent(o.id, x.params["id"]).view_for(o.id)))
        r.add("GET", "/v1/owner/questions", own(lambda o, _: c.questions(o.id)))
        r.add(
            "POST",
            "/v1/owner/questions/:id/answer",
            own(lambda o, x: c.answer_question(o.id, x.params["id"], x.body.get("answer")).view_for(o.id)),
        )
        r.add("GET", "/v1/owner/receipts", own(lambda o, x: c.receipts(o.id, x.q("proofs") == "1")))
        r.add("GET", "/v1/owner/activity", own(lambda o, _: c.activity(o.id)))
        r.add("GET", "/v1/owner/exposure", own(lambda o, _: c.exposure(o.id)))
        r.add("GET", "/v1/owner/updates", own(lambda o, x: c.updates(o.id, _int_q(x, "after", 0))))
        r.add("GET", "/v1/owner/interactions/:id", own(lambda o, x: c.interaction(o.id, x.params["id"])))
        r.add("GET", "/v1/owner/interactions/:id/effects", own(lambda o, x: c.effects(o.id, x.params["id"])))

        # agent
        r.add("GET", "/v1/agent/contacts", agent(lambda a, _: gw.contacts(a)))
        r.add("GET", "/v1/agent/describe", agent(lambda a, x: gw.describe(a, x.q("contact"))))
        r.add("POST", "/v1/agent/invoke", agent(lambda a, x: gw.invoke(a, InvokeRequest(
            contact=_str(x.body, "contact"), contract=_str(x.body, "contract"), op=_str(x.body, "op"),
            params=x.body.get("params", {}), mandate=_opt_str(x.body, "mandate")))))  # fmt: skip
        r.add("GET", "/v1/agent/tasks", agent(lambda a, _: gw.pending_tasks(a)))
        r.add("POST", "/v1/agent/tasks/:id/answer", agent(lambda a, x: gw.answer_task(a, x.params["id"], x.body.get("answer"))))
        r.add("GET", "/v1/agent/updates", agent(lambda a, x: gw.updates(a, _int_q(x, "after", 0))))
        r.add("GET", "/v1/agent/limits", agent(lambda a, x: gw.my_limits(a, x.q("contact") or "")))
        return r


class _MethodNotAllowed(Exception):
    pass


_SECURITY_HEADERS = [(b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]


def _allowed(value: str, allowed: tuple[str, ...]) -> bool:
    """Exact match, or "host:*" matching that host with any numeric port."""
    return any(value == a or (a.endswith(":*") and value.startswith(a[:-1]) and value[len(a) - 1 :].isdigit()) for a in allowed)


def _ack(fn: Callable[[str, str], None], owner_id: str, target: str, key: str) -> dict[str, bool]:
    fn(owner_id, target)
    return {key: True}


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


async def _read_body(receive: Receive) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        msg = await receive()
        if msg["type"] == "http.disconnect":
            break
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            raise invalid("body too large")
        chunks.append(chunk)
        if not msg.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(send: Send, status: int, body: Any) -> None:
    data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json; charset=utf-8"), (b"content-length", str(len(data)).encode()), *_SECURITY_HEADERS
        ],
    })  # fmt: skip
    await send({"type": "http.response.body", "body": data})


def _bearer(headers: dict[str, str]) -> str:
    m = _BEARER.match(headers.get("authorization", ""))
    if not m:
        raise VowraError("auth", "missing bearer token")
    return m.group(1)


def _str(body: dict[str, Any], key: str) -> str:
    v = body.get(key)
    if not isinstance(v, str) or not v:
        raise invalid(f"{key} is required")
    return v


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    v = body.get(key)
    return v if isinstance(v, str) else None


def _str_list(body: dict[str, Any], key: str) -> list[str]:
    v = body.get(key)
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise invalid(f"{key} must be a list of strings")
    return v


def _int_body(body: dict[str, Any], key: str, default: int) -> int:
    v = body.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int):
        raise invalid(f"{key} must be an integer")
    return v


def _int_q(ctx: Ctx, key: str, default: int) -> int:
    v = ctx.q(key)
    if v is None:
        return default
    if not v.isdigit():
        raise invalid(f"{key} must be a non-negative integer")
    return int(v)


def create_http_app(app: Vowra, opts: HttpOptions | None = None) -> VowraHttpApp:
    return VowraHttpApp(app, opts)
