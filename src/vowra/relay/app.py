"""Relay HTTP API (spec §4). It never sees plaintext and never learns who
deposits into a mailbox."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import time
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from vowra.crypto import pow as pow_
from vowra.crypto.keys import verify_object
from vowra.relay.store import RelayStore
from vowra.util import b64d, b64e, load_json_object, parse_iso

MAX_DEPOSIT = 300 * 1024
MAX_RECORD = 32 * 1024
CLOCK_SKEW = 300
HEADERS = {"cache-control": "no-store", "x-content-type-options": "nosniff"}


log = logging.getLogger("vowra.relay")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status, headers=HEADERS)


def _ok(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=HEADERS)


class RateLimiter:
    """Fixed-window counters per key, in memory (one process)."""

    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._windows: dict[str, tuple[int, int]] = defaultdict(lambda: (0, 0))

    def allow(self, key: str) -> bool:
        window = int(time.time() // 60)
        w, n = self._windows[key]
        if w != window:
            w, n = window, 0
        if n >= self.per_minute:
            return False
        self._windows[key] = (w, n + 1)
        return True


INVITE_PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width">
<title>Vowra invite</title><body style="font:16px system-ui;max-width:36rem;margin:3rem auto;padding:0 1rem">
<h1>You have a Vowra invite</h1><p>Give this whole link to your assistant (for example: "connect me using this Vowra link"),
or paste it in your Vowra console under <b>Contacts → Accept invite</b>.</p>
<p>The secret part of the link stays in your browser; this server never sees it.</p>"""


def _valid_mailbox_id(mid: str) -> bool:
    return mid.startswith("m_") and 10 <= len(mid) <= 40 and all(c.isalnum() or c in "-_" for c in mid)


def create_relay_app(store: RelayStore | None = None, *, host: str = "localhost", public_url: str | None = None, lookups_per_minute: int = 60) -> Starlette:
    st = store or RelayStore()
    lookups = RateLimiter(lookups_per_minute)
    intro_deposits = RateLimiter(30)

    async def body_json(request: Request, limit: int) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > limit:
            raise ApiError(413, "too_large", "body too large")
        try:
            return load_json_object(raw, limit)
        except (ValueError, json.JSONDecodeError) as exc:
            raise ApiError(400, "invalid_request", "body must be a JSON object") from exc

    def client_ip(request: Request) -> str:
        fwd = request.headers.get("x-forwarded-for")
        return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "?")

    def check_mailbox_signature(request: Request, mailbox_id: str) -> None:
        rows = st.q("SELECT auth_key FROM mailboxes WHERE id=?", (mailbox_id,))
        if not rows:
            raise ApiError(404, "not_found", "no such mailbox")
        ts, nonce, sig = (request.headers.get(h, "") for h in ("vowra-timestamp", "vowra-nonce", "vowra-signature"))
        try:
            skew = abs(time.time() - parse_iso(ts).timestamp())
        except ValueError as exc:
            raise ApiError(401, "auth", "bad timestamp") from exc
        if skew > CLOCK_SKEW or len(nonce) != 32:
            raise ApiError(401, "auth", "stale or malformed request")
        path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        obj = {"method": request.method, "path": path, "ts": ts, "nonce": nonce, "sig": sig}
        if not verify_object(b64d(rows[0]["auth_key"]), "vowra/1 relay-request", obj):
            raise ApiError(401, "auth", "bad signature")
        if not st.use_nonce(f"mbx:{mailbox_id}", nonce):
            raise ApiError(401, "auth", "replayed request")

    async def put_record(request: Request) -> Response:
        address = request.path_params["address"]
        rec = await body_json(request, MAX_RECORD)
        if rec.get("v") != 1 or rec.get("address") != address or not address.endswith("@" + host):
            raise ApiError(400, "invalid_request", "record address must be <id>@" + host)
        try:
            ik = b64d(str(rec.get("ik", "")))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "bad ik") from exc
        if len(ik) != 32 or not verify_object(ik, "vowra/1 record", rec):
            raise ApiError(400, "invalid_request", "record signature does not verify")
        existing = st.q("SELECT ik, data FROM records WHERE address=?", (address,))
        if existing and existing[0]["ik"] != rec["ik"]:
            raise ApiError(409, "conflict", "a different identity key already owns this address")
        if existing and json.loads(existing[0]["data"]).get("updated", "") > str(rec.get("updated", "")):
            raise ApiError(409, "conflict", "record is older than the stored one")
        handle = rec.get("handle")
        if handle is not None:
            if not isinstance(handle, str) or not (3 <= len(handle) <= 32) or not handle.replace("_", "").isalnum() or handle != handle.lower():
                raise ApiError(400, "invalid_request", "handles are 3-32 lowercase letters, digits or _")
            taken = st.q("SELECT address FROM records WHERE handle=?", (handle,))
            if taken and taken[0]["address"] != address:
                raise ApiError(409, "conflict", "handle is taken")
        st.x(
            "INSERT INTO records VALUES (?,?,?,?,?) ON CONFLICT(address) DO UPDATE SET handle=excluded.handle, data=excluded.data, updated=excluded.updated",
            (address, rec["ik"], handle, json.dumps(rec), time.time()),
        )
        return _ok({"ok": True})

    async def get_record(request: Request) -> Response:
        if not lookups.allow(client_ip(request)):
            raise ApiError(429, "rate_limited", "too many lookups")
        rows = st.q("SELECT data FROM records WHERE address=?", (request.path_params["address"],))
        if not rows:
            raise ApiError(404, "not_found", "no such record")
        return _ok(json.loads(rows[0]["data"]))

    async def get_handle(request: Request) -> Response:
        if not lookups.allow(client_ip(request)):
            raise ApiError(429, "rate_limited", "too many lookups")
        rows = st.q("SELECT data FROM records WHERE handle=?", (request.path_params["handle"].lower(),))
        if not rows:
            raise ApiError(404, "not_found", "no such handle")
        return _ok(json.loads(rows[0]["data"]))

    async def put_mailbox(request: Request) -> Response:
        mid = request.path_params["id"]
        if not _valid_mailbox_id(mid):
            raise ApiError(400, "invalid_request", "bad mailbox id")
        body = await body_json(request, 4096)
        try:
            auth_key = b64d(str(body.get("auth_key", "")))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "bad auth_key") from exc
        if len(auth_key) != 32 or body.get("id") != mid or not verify_object(auth_key, "vowra/1 mailbox", body):
            raise ApiError(400, "invalid_request", "mailbox creation must be signed by its auth key")
        mode = body.get("deposit")
        if mode == "capability":
            cap_hash = body.get("cap_hash")
            if not isinstance(cap_hash, str) or len(cap_hash) < 40:
                raise ApiError(400, "invalid_request", "cap_hash required")
            pow_bits = None
        elif mode == "pow":
            cap_hash, pow_bits = None, int(body.get("pow_bits", 16))
            if not 8 <= pow_bits <= 28:
                raise ApiError(400, "invalid_request", "pow_bits must be 8-28")
        else:
            raise ApiError(400, "invalid_request", "deposit must be capability or pow")
        webhook = body.get("webhook")
        if webhook is not None and (not isinstance(webhook, str) or not webhook.startswith("https://") or len(webhook) > 512):
            raise ApiError(400, "invalid_request", "webhook must be an https URL")
        existing = st.q("SELECT auth_key FROM mailboxes WHERE id=?", (mid,))
        if existing and existing[0]["auth_key"] != body["auth_key"]:
            raise ApiError(409, "conflict", "mailbox exists")
        st.x(
            "INSERT INTO mailboxes VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode, cap_hash=excluded.cap_hash, pow_bits=excluded.pow_bits, webhook=excluded.webhook",
            (mid, body["auth_key"], mode, cap_hash, pow_bits, webhook, time.time()),
        )
        return _ok({"ok": True})

    async def deposit(request: Request) -> Response:
        mid = request.path_params["id"]
        rows = st.q("SELECT mode, cap_hash, pow_bits, webhook FROM mailboxes WHERE id=?", (mid,))
        if not rows:
            raise ApiError(404, "not_found", "no such mailbox")
        mb = rows[0]
        if mb["mode"] == "capability":
            auth = request.headers.get("authorization", "")
            if not auth.startswith("Deposit "):
                raise ApiError(401, "auth", "deposit capability required")
            try:
                cap = b64d(auth[8:].strip())
            except ValueError as exc:
                raise ApiError(401, "auth", "bad capability") from exc
            if not hmac.compare_digest(b64e(hashlib.sha256(cap).digest()), mb["cap_hash"]):
                raise ApiError(401, "auth", "bad capability")
        else:
            if not intro_deposits.allow(f"{mid}:{client_ip(request)}"):
                raise ApiError(429, "rate_limited", "too many deposits")
            if not pow_.check(mid, int(mb["pow_bits"]), request.headers.get("vowra-pow", "")):
                raise ApiError(401, "auth", "proof of work required")
        raw = await request.body()
        if not raw or len(raw) > MAX_DEPOSIT:
            raise ApiError(413, "too_large", "deposit too large")
        seq = st.x("INSERT INTO deposits (mailbox, body, at) VALUES (?,?,?)", (mid, raw, time.time()))
        wake = BackgroundTask(_wake, mb["webhook"], mid) if mb["webhook"] else None
        return JSONResponse({"seq": seq}, status_code=201, headers=HEADERS, background=wake)

    async def read_deposits(request: Request) -> Response:
        mid = request.path_params["id"]
        check_mailbox_signature(request, mid)
        after = int(request.query_params.get("after", "0"))
        limit = max(1, min(int(request.query_params.get("limit", "100")), 500))
        rows = st.q("SELECT seq, body, at FROM deposits WHERE mailbox=? AND seq>? ORDER BY seq LIMIT ?", (mid, after, limit + 1))
        items = [{"seq": r["seq"], "body": base64.b64encode(r["body"]).decode(), "at": r["at"]} for r in rows[:limit]]
        return _ok({"deposits": items, "more": len(rows) > limit})

    async def delete_deposits(request: Request) -> Response:
        mid = request.path_params["id"]
        check_mailbox_signature(request, mid)
        upto = int(request.query_params.get("upto", "0"))
        n = st.x("DELETE FROM deposits WHERE mailbox=? AND seq<=?", (mid, upto))
        return _ok({"deleted": n})

    async def invite_page(request: Request) -> Response:
        return HTMLResponse(INVITE_PAGE, headers=HEADERS)

    async def health(request: Request) -> Response:
        return _ok({"ok": True, "role": "relay", "protocol": "vowra/1"})

    async def well_known(request: Request) -> Response:
        return _ok({"protocol": "vowra/1", "role": "relay", "host": host, "url": public_url or f"https://{host}"})

    routes = [
        Route("/healthz", health),
        Route("/.well-known/vowra", well_known),
        Route("/i", invite_page),
        Route("/v1/records/{address}", put_record, methods=["PUT"]),
        Route("/v1/records/{address}", get_record, methods=["GET"]),
        Route("/v1/handles/{handle}", get_handle),
        Route("/v1/mailboxes/{id}", put_mailbox, methods=["PUT"]),
        Route("/v1/mailboxes/{id}/deposits", deposit, methods=["POST"]),
        Route("/v1/mailboxes/{id}/deposits", read_deposits, methods=["GET"]),
        Route("/v1/mailboxes/{id}/deposits", delete_deposits, methods=["DELETE"]),
    ]

    async def on_error(request: Request, exc: Exception) -> Response:
        if isinstance(exc, ApiError):
            return _err(exc.status, exc.code, exc.message)
        if isinstance(exc, ValueError):
            return _err(400, "invalid_request", "invalid request")
        return _err(500, "internal", "internal error")

    app = Starlette(routes=routes, exception_handlers={Exception: on_error, ApiError: on_error})
    app.state.store = st
    return app


async def _wake(url: str, mailbox_id: str) -> None:
    """Best-effort wake-up call to the mailbox owner's node; never follows redirects or reaches private addresses."""
    import anyio
    import httpx

    from vowra.net import is_public_host

    host = urlparse(url).hostname or ""
    if not await anyio.to_thread.run_sync(is_public_host, host):
        return
    try:
        async with httpx.AsyncClient(timeout=3, follow_redirects=False) as client:
            await client.post(url, json={"mailbox": mailbox_id})
    except httpx.HTTPError:
        log.info("webhook for %s failed", mailbox_id)
