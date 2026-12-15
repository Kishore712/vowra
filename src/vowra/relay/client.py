"""Synchronous relay client used by nodes."""

from __future__ import annotations

import base64
import secrets
from typing import Any

import httpx

from vowra.crypto import pow as pow_
from vowra.crypto.keys import SigningKey, sign_object
from vowra.util import b64e, iso, now, sha256


class RelayError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code = status, code


class RelayClient:
    def __init__(self, base_url: str, *, client: httpx.Client | None = None, timeout: float = 10) -> None:
        self.base_url = base_url.rstrip("/")
        self._http = client or httpx.Client(base_url=self.base_url, timeout=timeout)

    def close(self) -> None:
        self._http.close()

    def _req(self, method: str, url: str, **kw: Any) -> httpx.Response:
        try:
            return self._http.request(method, url, **kw)
        except httpx.TransportError as exc:
            raise RelayError(0, "unreachable", f"relay unreachable: {type(exc).__name__}") from exc

    def _check(self, r: httpx.Response) -> Any:
        if r.status_code >= 400:
            try:
                e = r.json()["error"]
                raise RelayError(r.status_code, e["code"], e["message"])
            except (ValueError, KeyError) as exc:
                raise RelayError(r.status_code, "error", r.text[:200]) from exc
        return r.json()

    def info(self) -> dict[str, Any]:
        info: dict[str, Any] = self._check(self._req("GET", "/.well-known/vowra"))
        return info

    def put_record(self, record: dict[str, Any]) -> None:
        self._check(self._req("PUT", f"/v1/records/{record['address']}", json=record))

    def get_record(self, address: str) -> dict[str, Any]:
        rec: dict[str, Any] = self._check(self._req("GET", f"/v1/records/{address}"))
        return rec

    def get_handle(self, handle: str) -> dict[str, Any] | None:
        r = self._req("GET", f"/v1/handles/{handle}")
        if r.status_code == 404:
            return None
        rec: dict[str, Any] = self._check(r)
        return rec

    def create_mailbox(self, mailbox_id: str, key: SigningKey, *, cap: bytes | None = None, pow_bits: int | None = None, webhook: str | None = None) -> None:
        body: dict[str, Any] = {"id": mailbox_id, "auth_key": key.public_b64}
        if cap is not None:
            body.update(deposit="capability", cap_hash=b64e(sha256(cap)))
        else:
            body.update(deposit="pow", pow_bits=pow_bits or 16)
        if webhook:
            body["webhook"] = webhook
        self._check(self._req("PUT", f"/v1/mailboxes/{mailbox_id}", json=sign_object(key, "vowra/1 mailbox", body)))

    def deposit(self, mailbox_id: str, body: bytes, *, cap: bytes | None = None, pow_bits: int | None = None) -> int:
        headers = {"content-type": "application/octet-stream"}
        if cap is not None:
            headers["authorization"] = "Deposit " + b64e(cap)
        else:
            headers["vowra-pow"] = pow_.solve(mailbox_id, pow_bits or 16)
        return int(self._check(self._req("POST", f"/v1/mailboxes/{mailbox_id}/deposits", content=body, headers=headers))["seq"])

    def _signed(self, method: str, path: str, key: SigningKey) -> dict[str, str]:
        ts, nonce = iso(now()), secrets.token_hex(16)
        signed = sign_object(key, "vowra/1 relay-request", {"method": method, "path": path, "ts": ts, "nonce": nonce})
        return {"vowra-timestamp": ts, "vowra-nonce": nonce, "vowra-signature": signed["sig"]}

    def read(self, mailbox_id: str, key: SigningKey, after: int = 0, limit: int = 100) -> tuple[list[tuple[int, bytes]], bool]:
        path = f"/v1/mailboxes/{mailbox_id}/deposits?after={after}&limit={limit}"
        data = self._check(self._req("GET", path, headers=self._signed("GET", path, key)))
        return [(d["seq"], base64.b64decode(d["body"])) for d in data["deposits"]], bool(data["more"])

    def delete_upto(self, mailbox_id: str, key: SigningKey, upto: int) -> None:
        path = f"/v1/mailboxes/{mailbox_id}/deposits?upto={upto}"
        self._check(self._req("DELETE", path, headers=self._signed("DELETE", path, key)))
