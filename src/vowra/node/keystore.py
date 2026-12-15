"""Sealing of secrets at rest. Every private key and relationship secret the
node stores is encrypted with the node master key (AES-256-GCM).

The master key comes from a KeyProvider: a local file for development and
self-hosting, or a key released by Cloud KMS only to an attested image
(see deploy/ and the security architecture)."""

from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path
from typing import Protocol

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vowra.util import b64d, b64e


class KeyProvider(Protocol):
    def master_key(self) -> bytes: ...


class StaticKeyProvider:
    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or secrets.token_bytes(32)

    def master_key(self) -> bytes:
        return self._key


class FileKeyProvider:
    """Creates a 32-byte key file (mode 0600) on first use."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def master_key(self) -> bytes:
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
        data = self.path.read_bytes()
        if len(data) != 32:
            raise ValueError(f"{self.path} must hold exactly 32 bytes")
        return data


class EnvKeyProvider:
    """Reads a base64url key from an environment variable (for platforms that
    inject a secret released after attestation)."""

    def __init__(self, var: str = "VOWRA_MASTER_KEY") -> None:
        self.var = var

    def master_key(self) -> bytes:
        key = b64d(os.environ[self.var])
        if len(key) != 32:
            raise ValueError(f"{self.var} must decode to 32 bytes")
        return key


class ConfidentialSpaceKmsKeyProvider:
    """The master key for a node running in Google Confidential Space.

    The key never exists outside the trusted execution environment in plain
    form. On first boot the node generates it and asks Cloud KMS to wrap it;
    the wrapped key is stored on the data disk. On every boot the node
    unwraps it again. Both calls authenticate with the workload's attestation
    token, exchanged at Google STS through a workload identity pool whose
    provider only accepts tokens for the approved image digest, with
    debugging disabled, on Confidential Space hardware. The VM's operator,
    its service account and anyone with the disk cannot unwrap the key."""

    TOKEN_PATH = "/run/container_launcher/attestation_verifier_claims_token"  # noqa: S105 - a file path
    STS_URL = "https://sts.googleapis.com/v1/token"
    KMS_URL = "https://cloudkms.googleapis.com/v1/"

    def __init__(self, *, kms_key: str, wip_provider: str, wrapped_path: str | Path, token_path: str | None = None, http: httpx.Client | None = None) -> None:
        if not kms_key.startswith("projects/") or "/cryptoKeys/" not in kms_key:
            raise ValueError("kms_key must be projects/.../locations/.../keyRings/.../cryptoKeys/...")
        if not wip_provider.startswith("//iam.googleapis.com/projects/"):
            raise ValueError("wip_provider must be //iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER")
        self.kms_key, self.wip_provider = kms_key, wip_provider
        self.wrapped_path, self.token_path = Path(wrapped_path), token_path or self.TOKEN_PATH
        self.http = http or httpx.Client(timeout=15)

    def _access_token(self) -> str:
        subject = Path(self.token_path).read_text().strip()
        r = self.http.post(
            self.STS_URL,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "audience": self.wip_provider,
                "scope": "https://www.googleapis.com/auth/cloudkms",
                "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "subject_token": subject,
            },
        )
        if r.status_code != 200:
            raise PermissionError(f"attestation was not accepted by the workload identity pool ({r.status_code}): {r.text[:300]}")
        return str(r.json()["access_token"])

    def _kms(self, op: str, body: dict[str, str]) -> dict[str, str]:
        r = self.http.post(f"{self.KMS_URL}{self.kms_key}:{op}", json=body, headers={"authorization": "Bearer " + self._access_token()})
        if r.status_code != 200:
            raise PermissionError(f"Cloud KMS refused {op} ({r.status_code}): {r.text[:300]}")
        data: dict[str, str] = r.json()
        return data

    def master_key(self) -> bytes:
        aad = base64.b64encode(b"vowra/1 master-key").decode()
        if self.wrapped_path.exists():
            wrapped = self.wrapped_path.read_text().strip()
            key = base64.b64decode(self._kms("decrypt", {"ciphertext": wrapped, "additionalAuthenticatedData": aad})["plaintext"])
            if len(key) != 32:
                raise ValueError("unwrapped key has the wrong length")
            return key
        key = secrets.token_bytes(32)
        wrapped = self._kms("encrypt", {"plaintext": base64.b64encode(key).decode(), "additionalAuthenticatedData": aad})["ciphertext"]
        self.wrapped_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.wrapped_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(wrapped)
        return key


class Sealer:
    def __init__(self, provider: KeyProvider) -> None:
        self._aead = AESGCM(provider.master_key())

    def seal(self, data: bytes, context: str) -> str:
        nonce = secrets.token_bytes(12)
        return b64e(nonce + self._aead.encrypt(nonce, data, context.encode()))

    def unseal(self, sealed: str, context: str) -> bytes:
        raw = b64d(sealed)
        return self._aead.decrypt(raw[:12], raw[12:], context.encode())
