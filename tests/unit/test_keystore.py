from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest

from vowra.node.keystore import ConfidentialSpaceKmsKeyProvider, FileKeyProvider, Sealer, StaticKeyProvider

KEY = "projects/p/locations/us/keyRings/vowra/cryptoKeys/node"
WIP = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/vowra/providers/attested"


class FakeGoogle:
    """Google STS and Cloud KMS, accepting only the expected attestation token."""

    def __init__(self, accepted_token: str) -> None:
        self.accepted, self.wrapped = accepted_token, {}
        self.calls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path)
        if request.url.host == "sts.googleapis.com":
            form = httpx.QueryParams(request.content.decode())
            if form.get("subject_token") != self.accepted or form.get("audience") != WIP:
                return httpx.Response(403, json={"error": "unauthorized_client"})
            return httpx.Response(200, json={"access_token": "fed-token"})
        assert request.headers["authorization"] == "Bearer fed-token"
        body = json.loads(request.content)
        if request.url.path.endswith(":encrypt"):
            ct = base64.b64encode(b"wrapped:" + base64.b64decode(body["plaintext"])).decode()
            return httpx.Response(200, json={"ciphertext": ct})
        raw = base64.b64decode(body["ciphertext"])
        return httpx.Response(200, json={"plaintext": base64.b64encode(raw.removeprefix(b"wrapped:")).decode()})


def _provider(tmp_path: Path, google: FakeGoogle, token: str) -> ConfidentialSpaceKmsKeyProvider:
    (tmp_path / "token").write_text(token)
    return ConfidentialSpaceKmsKeyProvider(
        kms_key=KEY,
        wip_provider=WIP,
        wrapped_path=tmp_path / "data" / "master.key.wrapped",
        token_path=str(tmp_path / "token"),
        http=httpx.Client(transport=httpx.MockTransport(google.handler)),
    )


def test_key_is_wrapped_on_first_boot_and_unwrapped_after(tmp_path: Path) -> None:
    google = FakeGoogle("attested-jwt")
    k1 = _provider(tmp_path, google, "attested-jwt").master_key()
    wrapped = tmp_path / "data" / "master.key.wrapped"
    assert wrapped.exists() and wrapped.stat().st_mode & 0o077 == 0
    k2 = _provider(tmp_path, google, "attested-jwt").master_key()
    assert k1 == k2 and len(k1) == 32
    assert any(c.endswith(":encrypt") for c in google.calls) and any(c.endswith(":decrypt") for c in google.calls)


def test_unattested_workloads_get_no_key(tmp_path: Path) -> None:
    google = FakeGoogle("attested-jwt")
    _provider(tmp_path, google, "attested-jwt").master_key()
    with pytest.raises(PermissionError):
        _provider(tmp_path, google, "debug-image-jwt").master_key()


def test_bad_configuration_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        ConfidentialSpaceKmsKeyProvider(kms_key="nope", wip_provider=WIP, wrapped_path=tmp_path / "x")
    with pytest.raises(ValueError):
        ConfidentialSpaceKmsKeyProvider(kms_key=KEY, wip_provider="nope", wrapped_path=tmp_path / "x")


def test_file_provider_and_sealer(tmp_path: Path) -> None:
    p = FileKeyProvider(tmp_path / "k")
    assert p.master_key() == p.master_key() and (tmp_path / "k").stat().st_mode & 0o077 == 0
    s = Sealer(StaticKeyProvider())
    sealed = s.seal(b"secret", "ctx-a")
    assert s.unseal(sealed, "ctx-a") == b"secret"
    with pytest.raises(Exception):  # noqa: B017 - InvalidTag
        s.unseal(sealed, "ctx-b")
