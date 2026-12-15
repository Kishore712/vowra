"""Attestation of nodes (spec §10).

A node running in Google Confidential Space asks the launcher for an OIDC
attestation token whose `eat_nonce` binds the account's public keys. Peers and
owners verify it against Google's published keys and an allow-list of image
digests. Other TEEs can implement the same two functions."""

from __future__ import annotations

import http.client
import json
import socket
import time
from collections.abc import Collection
from typing import Any, Protocol

from vowra.util import b64e, canonical_json, sha256

GCP_ISSUER = "https://confidentialcomputing.googleapis.com"
GCP_SOCKET = "/run/container_launcher/teeserver.sock"
DEFAULT_AUDIENCE = "vowra"


def binding_nonce(ik: str, ka: str) -> str:
    return b64e(sha256(canonical_json({"ik": ik, "ka": ka})))


class Attestor(Protocol):
    def evidence(self, ik: str, ka: str) -> dict[str, Any] | None: ...


class NoAttestor:
    def evidence(self, ik: str, ka: str) -> dict[str, Any] | None:
        return None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost")
        self._path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self._path)
        self.sock = s


class GcpConfidentialSpaceAttestor:
    """Fetches tokens from the Confidential Space launcher; caches them for
    50 minutes per key binding."""

    def __init__(self, audience: str = DEFAULT_AUDIENCE, socket_path: str = GCP_SOCKET) -> None:
        self.audience, self.socket_path = audience, socket_path
        self._cache: dict[str, tuple[float, str]] = {}

    def evidence(self, ik: str, ka: str) -> dict[str, Any] | None:
        nonce = binding_nonce(ik, ka)
        hit = self._cache.get(nonce)
        if hit and time.time() - hit[0] < 3000:
            return {"type": "gcp-confidential-space", "token": hit[1]}
        conn = _UnixHTTPConnection(self.socket_path)
        body = json.dumps({"audience": self.audience, "token_type": "OIDC", "nonces": [nonce]})
        conn.request("POST", "/v1/token", body=body, headers={"content-type": "application/json"})
        resp = conn.getresponse()
        token = resp.read().decode().strip()
        if resp.status != 200:
            raise RuntimeError(f"attestation token request failed: {resp.status}")
        self._cache[nonce] = (time.time(), token)
        return {"type": "gcp-confidential-space", "token": token}


def verify_gcp_token(
    token: str, *, ik: str, ka: str, approved_digests: Collection[str] | None, audience: str = DEFAULT_AUDIENCE, jwks_client: Any = None
) -> dict[str, Any]:
    """Verify a Confidential Space attestation token for a record's keys.
    Returns the claims; raises ValueError on any failure."""
    import jwt

    client = jwks_client or jwt.PyJWKClient(_jwks_uri(), cache_keys=True)
    try:
        key = client.get_signing_key_from_jwt(token)
        claims: dict[str, Any] = jwt.decode(
            token, key.key, algorithms=["RS256"], audience=audience, issuer=GCP_ISSUER, options={"require": ["exp", "iat", "iss", "aud"]}
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"attestation token invalid: {exc}") from exc
    if claims.get("swname") != "CONFIDENTIAL_SPACE":
        raise ValueError("not a Confidential Space workload")
    if claims.get("dbgstat") != "disabled-since-boot":
        raise ValueError("debugging is enabled on this workload")
    nonces = claims.get("eat_nonce")
    nonces = [nonces] if isinstance(nonces, str) else (nonces or [])
    if binding_nonce(ik, ka) not in nonces:
        raise ValueError("attestation does not bind this record's keys")
    digest = (claims.get("submods") or {}).get("container", {}).get("image_digest")
    if approved_digests is not None and digest not in approved_digests:
        raise ValueError(f"image {digest} is not on the approved list")
    return claims


def _jwks_uri() -> str:
    import httpx

    return str(httpx.get(GCP_ISSUER + "/.well-known/openid-configuration", timeout=5).json()["jwks_uri"])
