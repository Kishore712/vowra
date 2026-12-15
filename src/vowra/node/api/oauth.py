"""OAuth 2.1 authorization server for agents (MCP clients such as Claude and
Muse): RFC 9728 resource metadata, RFC 8414 server metadata, client ID
metadata documents and dynamic client registration, PKCE (S256), resource
indicators, short-lived access tokens and rotating refresh tokens with reuse
detection."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from vowra.net import is_public_host
from vowra.node.core import Node, NodeError
from vowra.util import sha256

ACCESS_TTL = 15 * 60
REFRESH_TTL = 30 * 86400
CODE_TTL = 600
SCOPES = ["vowra"]
BLOCKED_SCHEMES = {"javascript", "data", "file", "vbscript", "blob", "about"}


def _is_loopback_redirect(u: str) -> bool:
    p = urlparse(u)
    return p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1", "::1")


def _valid_redirect(u: str) -> bool:
    p = urlparse(u)
    if p.fragment or not p.scheme:
        return False
    if p.scheme == "https":
        return bool(p.hostname)
    if p.scheme == "http":
        return _is_loopback_redirect(u)
    # Native apps may use private-use URI schemes (RFC 8252), such as cursor://
    return re.fullmatch(r"[a-z][a-z0-9+.-]{1,40}", p.scheme) is not None and p.scheme not in BLOCKED_SCHEMES


class OAuthServer:
    def __init__(self, node: Node, *, allow_insecure_metadata: bool = False) -> None:
        self.node = node
        self.base = node.config.base_url.rstrip("/")
        self.resource = self.base + "/mcp"
        self.allow_insecure_metadata = allow_insecure_metadata

    # ---------------------------------------------------------------- metadata
    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "authorization_servers": [self.base],
            "scopes_supported": SCOPES,
            "bearer_methods_supported": ["header"],
            "resource_name": "Vowra",
        }

    def server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.base,
            "authorization_endpoint": self.base + "/oauth/authorize",
            "token_endpoint": self.base + "/oauth/token",
            "registration_endpoint": self.base + "/oauth/register",
            "scopes_supported": SCOPES,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "client_id_metadata_document_supported": True,
        }

    # ----------------------------------------------------------------- clients
    def register(self, meta: dict[str, Any]) -> dict[str, Any]:
        uris = meta.get("redirect_uris")
        if not isinstance(uris, list) or not uris or len(uris) > 10 or not all(isinstance(u, str) and _valid_redirect(u) for u in uris):
            raise NodeError("invalid_redirect_uri", "redirect_uris must be https, loopback or a native app scheme")
        name = str(meta.get("client_name") or "Unnamed client")[:80]
        client_id = "vwcl_" + secrets.token_urlsafe(16)
        data = {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": uris,
            "registered": time.time(),
            "kind": "dcr",
            "client_uri": str(meta.get("client_uri") or "")[:200],
            "logo_uri": str(meta.get("logo_uri") or "")[:300],
        }
        self.node.db.x("INSERT INTO oauth_clients VALUES (?,?)", (client_id, self.node.db.dumps(data)))
        return {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }

    def client(self, client_id: str) -> dict[str, Any]:
        row = self.node.db.one("SELECT data FROM oauth_clients WHERE client_id=?", (client_id,))
        if row:
            data: dict[str, Any] = self.node.db.loads(row["data"])
            if data["kind"] == "dcr" or time.time() - data.get("fetched", 0) < 3600:
                return data
        if client_id.startswith("https://"):
            return self._fetch_metadata_document(client_id)
        raise NodeError("invalid_client", "unknown client")

    def _fetch_metadata_document(self, url: str) -> dict[str, Any]:
        p = urlparse(url)
        if not p.hostname or not p.path or p.path == "/" or (not self.allow_insecure_metadata and not is_public_host(p.hostname)):
            raise NodeError("invalid_client", "client id metadata document URL is not allowed")
        try:
            r = httpx.get(url, timeout=5, follow_redirects=False, headers={"accept": "application/json"})
        except httpx.HTTPError as exc:
            raise NodeError("invalid_client", "could not fetch the client metadata document") from exc
        if r.status_code != 200 or len(r.content) > 10_000:
            raise NodeError("invalid_client", "could not fetch the client metadata document")
        try:
            meta = r.json()
        except ValueError as exc:
            raise NodeError("invalid_client", "client metadata document is not JSON") from exc
        if not isinstance(meta, dict) or meta.get("client_id") != url:
            raise NodeError("invalid_client", "client metadata document must name its own URL as client_id")
        uris = meta.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) and _valid_redirect(u) for u in uris):
            raise NodeError("invalid_client", "client metadata document has no valid redirect_uris")
        data = {
            "client_id": url,
            "client_name": str(meta.get("client_name") or p.hostname)[:80],
            "redirect_uris": uris,
            "kind": "cimd",
            "fetched": time.time(),
            "client_uri": str(meta.get("client_uri") or "")[:200],
            "logo_uri": str(meta.get("logo_uri") or "")[:300],
        }
        self.node.db.x("INSERT INTO oauth_clients VALUES (?,?) ON CONFLICT(client_id) DO UPDATE SET data=excluded.data", (url, self.node.db.dumps(data)))
        return data

    # --------------------------------------------------------------- authorize
    def validate_authorize(self, q: dict[str, str]) -> dict[str, Any]:
        if q.get("response_type") != "code":
            raise NodeError("unsupported_response_type", "response_type must be code")
        client = self.client(q.get("client_id", ""))
        redirect_uri = q.get("redirect_uri") or (client["redirect_uris"][0] if len(client["redirect_uris"]) == 1 else "")
        if redirect_uri not in client["redirect_uris"]:
            raise NodeError("invalid_request", "redirect_uri does not match the client's registration")
        if q.get("code_challenge_method") != "S256" or not 43 <= len(q.get("code_challenge", "")) <= 128:
            raise NodeError("invalid_request", "PKCE with S256 is required")
        resource = q.get("resource")
        if resource and resource.rstrip("/") not in (self.resource, self.base):
            raise NodeError("invalid_target", "unknown resource")
        return {
            "client": client,
            "redirect_uri": redirect_uri,
            "state": q.get("state"),
            "code_challenge": q["code_challenge"],
            "scope": q.get("scope") or "vowra",
            "resource": self.resource,
        }

    def issue_code(self, req: dict[str, Any], account_id: str, agent_id: str) -> str:
        code = secrets.token_urlsafe(32)
        data = {
            "client_id": req["client"]["client_id"],
            "redirect_uri": req["redirect_uri"],
            "code_challenge": req["code_challenge"],
            "account_id": account_id,
            "agent_id": agent_id,
            "scope": req["scope"],
            "resource": req["resource"],
        }
        self.node.db.x("INSERT INTO oauth_codes VALUES (?,?,?)", (sha256(code).hex(), self.node.db.dumps(data), time.time() + CODE_TTL))
        return code

    # ------------------------------------------------------------------- token
    def token(self, form: dict[str, str]) -> dict[str, Any]:
        grant = form.get("grant_type")
        if grant == "authorization_code":
            return self._exchange_code(form)
        if grant == "refresh_token":
            return self._refresh(form)
        raise NodeError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")

    def _exchange_code(self, form: dict[str, str]) -> dict[str, Any]:
        h = sha256(form.get("code", "")).hex()
        with self.node.db.tx():
            row = self.node.db.one("SELECT data, expires FROM oauth_codes WHERE code_hash=?", (h,))
            self.node.db.x("DELETE FROM oauth_codes WHERE code_hash=?", (h,))
        if not row or row["expires"] < time.time():
            raise NodeError("invalid_grant", "code is invalid or expired")
        data = self.node.db.loads(row["data"])
        if form.get("client_id") != data["client_id"] or form.get("redirect_uri", data["redirect_uri"]) != data["redirect_uri"]:
            raise NodeError("invalid_grant", "client or redirect_uri mismatch")
        verifier = form.get("code_verifier", "")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if not secrets.compare_digest(challenge, data["code_challenge"]):
            raise NodeError("invalid_grant", "PKCE verification failed")
        resource = form.get("resource")
        if resource and resource.rstrip("/") not in (self.resource, self.base):
            raise NodeError("invalid_target", "unknown resource")
        return self._pair(data["account_id"], data["agent_id"], family=secrets.token_hex(16))

    def _refresh(self, form: dict[str, str]) -> dict[str, Any]:
        h = sha256(form.get("refresh_token", "")).hex()
        row = self.node.db.one("SELECT * FROM tokens WHERE hash=? AND kind='refresh'", (h,))
        if not row or row["revoked"] or row["expires"] < time.time():
            raise NodeError("invalid_grant", "refresh token is invalid or expired")
        if row["used"]:
            # Reuse of a rotated refresh token: someone copied it. Revoke the whole family.
            self.node.db.x("UPDATE tokens SET revoked=1 WHERE family=?", (row["family"],))
            raise NodeError("invalid_grant", "refresh token reuse detected; sign in again")
        self.node.db.x("UPDATE tokens SET used=1 WHERE hash=?", (h,))
        agent = self.node.agent(row["account_id"], row["agent_id"])
        if agent["status"] == "revoked":
            raise NodeError("invalid_grant", "this agent was revoked")
        return self._pair(row["account_id"], row["agent_id"], family=row["family"])

    def _pair(self, account_id: str, agent_id: str, family: str) -> dict[str, Any]:
        access = self.node.issue_token(account_id, agent_id, "access", ACCESS_TTL, family)
        refresh = self.node.issue_token(account_id, agent_id, "refresh", REFRESH_TTL, family)
        return {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "refresh_token": refresh, "scope": "vowra"}
