"""Attestation tokens: what peers accept, using a locally signed stand-in for
Google's Confidential Space token issuer."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import Net
from vowra.attestation import GCP_ISSUER, binding_nonce, verify_gcp_token
from vowra.node.core import NodeError

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
DIGEST = "sha256:" + "ab" * 32


class FakeJwks:
    def get_signing_key_from_jwt(self, token: str) -> Any:
        return type("K", (), {"key": KEY.public_key()})()


def token(ik: str, ka: str, **over: Any) -> str:
    claims = {
        "iss": GCP_ISSUER,
        "aud": "vowra",
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
        "swname": "CONFIDENTIAL_SPACE",
        "dbgstat": "disabled-since-boot",
        "hwmodel": "GCP_INTEL_TDX",
        "eat_nonce": [binding_nonce(ik, ka)],
        "submods": {"container": {"image_digest": DIGEST}},
    }
    claims.update(over)
    return jwt.encode(claims, KEY, algorithm="RS256")


def test_valid_token_binds_keys_and_image() -> None:
    claims = verify_gcp_token(token("ik", "ka"), ik="ik", ka="ka", approved_digests={DIGEST}, jwks_client=FakeJwks())
    assert claims["hwmodel"] == "GCP_INTEL_TDX"


@pytest.mark.parametrize(
    "over,why",
    [
        ({"dbgstat": "enabled"}, "debugging"),
        ({"swname": "GCE"}, "Confidential Space"),
        ({"eat_nonce": ["other"]}, "bind"),
        ({"submods": {"container": {"image_digest": "sha256:" + "00" * 32}}}, "approved"),
        ({"iss": "https://evil.example"}, "invalid"),
        ({"exp": int(time.time()) - 10}, "invalid"),
    ],
)
def test_bad_tokens_are_refused(over: dict[str, Any], why: str) -> None:
    with pytest.raises(ValueError, match=why):
        verify_gcp_token(token("ik", "ka", **over), ik="ik", ka="ka", approved_digests={DIGEST}, jwks_client=FakeJwks())


def test_token_for_other_keys_is_refused() -> None:
    with pytest.raises(ValueError):
        verify_gcp_token(token("ik", "ka"), ik="ik2", ka="ka", approved_digests=None, jwks_client=FakeJwks())


class FakeAttestor:
    def evidence(self, ik: str, ka: str) -> dict[str, Any]:
        return {"type": "gcp-confidential-space", "token": token(ik, ka)}


def test_nodes_that_require_attestation_refuse_unattested_peers(net: Net) -> None:
    na = net.node("http://a.test", peer_attestation="require", approved_digests=frozenset({DIGEST}))
    na.jwks_client = FakeJwks()
    nb, nc = net.node("http://b.test"), net.node("http://c.test")
    nc.attestor = FakeAttestor()
    nb.jwks_client = FakeJwks()
    a = na.create_account("A", handle="attested_a")
    b, c = nb.create_account("B", handle="plain_b"), nc.create_account("C", handle="tee_c")
    with pytest.raises(NodeError) as e:
        na.connect(a["id"], handle="plain_b")
    assert e.value.code == "unattested"
    na.connect(a["id"], handle="tee_c")
    net.settle()
    (contact,) = na.owner_contacts(a["id"])
    assert contact["peer_attestation"]["verified"] and contact["peer_attestation"]["image_digest"] == DIGEST
    # the unattested node can still reach out, but the attested-only node never accepts it
    nb.connect(b["id"], handle="attested_a")
    net.settle()
    assert [x["name"] for x in na.owner_contacts(a["id"])] == ["C"]
    del c
