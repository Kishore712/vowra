"""Owner authentication: passkeys (WebAuthn) for the console, and signed
requests for the CLI. Sessions are server-side, referenced by an HttpOnly
cookie, and paired with a CSRF token."""

from __future__ import annotations

import contextlib
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from vowra.crypto.keys import verify_object
from vowra.node.core import Node, NodeError
from vowra.util import b64d, b64e, parse_iso, sha256

SESSION_TTL = 7 * 86400
CHALLENGE_TTL = 300
STEP_UP_WINDOW = 300
CLOCK_SKEW = 300


class OwnerAuth:
    def __init__(self, node: Node) -> None:
        self.node = node
        u = urlparse(node.config.base_url)
        self.origin = f"{u.scheme}://{u.netloc}"
        self.rp_id = u.hostname or "localhost"

    # ---------------------------------------------------------------- sessions
    def _new_session(self, account_id: str | None, data: dict[str, Any], ttl: float) -> str:
        sid = secrets.token_urlsafe(32)
        self.node.db.x("INSERT INTO sessions VALUES (?,?,?,?)", (sha256(sid).hex(), account_id, self.node.db.dumps(data), time.time() + ttl))
        return sid

    def session(self, sid: str | None) -> dict[str, Any] | None:
        if not sid:
            return None
        row = self.node.db.one("SELECT account_id, data, expires FROM sessions WHERE id_hash=?", (sha256(sid).hex(),))
        if not row or row["expires"] < time.time():
            return None
        data: dict[str, Any] = self.node.db.loads(row["data"])
        data["account_id"] = row["account_id"]
        return data

    def _update_session(self, sid: str, data: dict[str, Any]) -> None:
        clean = {k: v for k, v in data.items() if k != "account_id"}
        self.node.db.x("UPDATE sessions SET data=? WHERE id_hash=?", (self.node.db.dumps(clean), sha256(sid).hex()))

    def logout(self, sid: str | None) -> None:
        if sid:
            self.node.db.x("DELETE FROM sessions WHERE id_hash=?", (sha256(sid).hex(),))

    def logged_in(self, sid: str | None) -> dict[str, Any]:
        s = self.session(sid)
        if not s or not s.get("account_id") or s.get("kind") != "owner":
            raise NodeError("auth", "sign in first", 401)
        return s

    def strong(self, s: dict[str, Any]) -> bool:
        return time.time() - float(s.get("step_up_at", 0)) < STEP_UP_WINDOW

    # ---------------------------------------------------------------- passkeys
    def signup_options(self, display_name: str) -> tuple[str, str]:
        if self.node.config.signup != "open":
            raise NodeError("signup_closed", "sign-up is closed on this node", 403)
        display_name = display_name.strip()
        if not 1 <= len(display_name) <= 80:
            raise NodeError("invalid_request", "display name must be 1-80 characters")
        user_id = secrets.token_bytes(16)
        opts = generate_registration_options(
            rp_id=self.rp_id,
            rp_name="Vowra",
            user_name=display_name,
            user_id=user_id,
            user_display_name=display_name,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED
            ),
        )
        cid = self._new_session(
            None,
            {"kind": "challenge", "purpose": "signup", "challenge": b64e(opts.challenge), "display_name": display_name, "user_id": b64e(user_id)},
            CHALLENGE_TTL,
        )
        return cid, options_to_json(opts)

    def add_passkey_options(self, s: dict[str, Any]) -> tuple[str, str]:
        acct = self.node.account(s["account_id"])
        existing = [
            PublicKeyCredentialDescriptor(id=b64d(r["credential_id"]))
            for r in self.node.db.q("SELECT credential_id FROM passkeys WHERE account_id=?", (acct["id"],))
        ]
        opts = generate_registration_options(
            rp_id=self.rp_id,
            rp_name="Vowra",
            user_name=acct["display_name"],
            user_id=acct["id"].encode()[:64],
            user_display_name=acct["display_name"],
            exclude_credentials=existing,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED
            ),
        )
        cid = self._new_session(None, {"kind": "challenge", "purpose": "add", "challenge": b64e(opts.challenge), "for_account": acct["id"]}, CHALLENGE_TTL)
        return cid, options_to_json(opts)

    def _take_challenge(self, cid: str | None, purpose: str) -> dict[str, Any]:
        s = self.session(cid)
        if not s or s.get("kind") != "challenge" or s.get("purpose") != purpose:
            raise NodeError("auth", "challenge expired; try again", 401)
        self.logout(cid)
        return s

    def signup_verify(self, cid: str | None, credential: dict[str, Any], handle: str | None = None) -> tuple[str, dict[str, Any]]:
        ch = self._take_challenge(cid, "signup")
        try:
            v = verify_registration_response(
                credential=credential,
                expected_challenge=b64d(ch["challenge"]),
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except Exception as exc:
            raise NodeError("auth", "passkey registration failed") from exc
        acct = self.node.create_account(ch["display_name"])
        self._store_passkey(acct["id"], v, "first passkey")
        if handle:
            with contextlib.suppress(NodeError):  # the account works without a handle
                acct = self.node.set_handle(acct["id"], handle)
        return self._owner_session(acct["id"], strong=True), acct

    def add_passkey_verify(self, cid: str | None, credential: dict[str, Any], label: str) -> None:
        ch = self._take_challenge(cid, "add")
        try:
            v = verify_registration_response(
                credential=credential,
                expected_challenge=b64d(ch["challenge"]),
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except Exception as exc:
            raise NodeError("auth", "passkey registration failed") from exc
        self._store_passkey(ch["for_account"], v, label)

    def _store_passkey(self, account_id: str, v: Any, label: str) -> None:
        self.node.db.x(
            "INSERT INTO passkeys VALUES (?,?,?)",
            (
                b64e(v.credential_id),
                account_id,
                self.node.db.dumps({"public_key": b64e(v.credential_public_key), "sign_count": v.sign_count, "label": label[:80], "created": time.time()}),
            ),
        )
        self.node._event(account_id, "passkey.added", {"label": label[:80]})

    def login_options(self, purpose: str = "login") -> tuple[str, str]:
        opts = generate_authentication_options(rp_id=self.rp_id, user_verification=UserVerificationRequirement.REQUIRED)
        cid = self._new_session(None, {"kind": "challenge", "purpose": purpose, "challenge": b64e(opts.challenge)}, CHALLENGE_TTL)
        return cid, options_to_json(opts)

    def _verify_assertion(self, ch: dict[str, Any], credential: dict[str, Any]) -> str:
        cred_id = credential.get("id") or credential.get("rawId")
        row = self.node.db.one("SELECT account_id, data FROM passkeys WHERE credential_id=?", (cred_id,))
        if not row:
            raise NodeError("auth", "unknown passkey", 401)
        pk = self.node.db.loads(row["data"])
        try:
            v = verify_authentication_response(
                credential=credential,
                expected_challenge=b64d(ch["challenge"]),
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                credential_public_key=b64d(pk["public_key"]),
                credential_current_sign_count=int(pk["sign_count"]),
                require_user_verification=True,
            )
        except Exception as exc:
            raise NodeError("auth", "passkey sign-in failed", 401) from exc
        pk["sign_count"] = v.new_sign_count
        self.node.db.x("UPDATE passkeys SET data=? WHERE credential_id=?", (self.node.db.dumps(pk), cred_id))
        return str(row["account_id"])

    def login_verify(self, cid: str | None, credential: dict[str, Any]) -> str:
        ch = self._take_challenge(cid, "login")
        account_id = self._verify_assertion(ch, credential)
        self.node._event(account_id, "owner.login", {"method": "passkey"})
        return self._owner_session(account_id, strong=True)

    def step_up_verify(self, sid: str, cid: str | None, credential: dict[str, Any]) -> None:
        s = self.logged_in(sid)
        ch = self._take_challenge(cid, "step_up")
        if self._verify_assertion(ch, credential) != s["account_id"]:
            raise NodeError("auth", "that passkey belongs to another account", 401)
        s["step_up_at"] = time.time()
        self._update_session(sid, s)

    def _owner_session(self, account_id: str, strong: bool) -> str:
        return self._new_session(account_id, {"kind": "owner", "csrf": secrets.token_urlsafe(24), "step_up_at": time.time() if strong else 0}, SESSION_TTL)

    # ------------------------------------------------------------- CLI signing
    def verify_signed(self, method: str, path: str, headers: dict[str, str], body: bytes) -> str:
        key, ts, nonce, sig = (headers.get(h, "") for h in ("x-vowra-key", "x-vowra-timestamp", "x-vowra-nonce", "x-vowra-signature"))
        if not key or not sig:
            raise NodeError("auth", "sign in first", 401)
        try:
            skew = abs(time.time() - parse_iso(ts).timestamp())
            pub = b64d(key)
        except ValueError as exc:
            raise NodeError("auth", "bad signed request", 401) from exc
        if skew > CLOCK_SKEW or len(nonce) != 32:
            raise NodeError("auth", "stale or malformed signed request", 401)
        obj = {"method": method, "path": path, "ts": ts, "nonce": nonce, "body": b64e(sha256(body)), "sig": sig}
        if not verify_object(pub, "vowra/1 owner-request", obj):
            raise NodeError("auth", "bad signature", 401)
        account_id = self.node.account_for_owner_key(key)
        if not account_id:
            raise NodeError("auth", "unknown owner key", 401)
        if not self.node.db.use_nonce("owner:" + key, nonce, time.time()):
            raise NodeError("auth", "replayed request", 401)
        return account_id
