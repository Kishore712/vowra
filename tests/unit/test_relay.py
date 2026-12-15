from __future__ import annotations

import secrets

import pytest

from tests.conftest import Net
from vowra.crypto.keys import SigningKey, sign_object
from vowra.relay.client import RelayClient, RelayError
from vowra.util import iso, now


def _client(net: Net) -> RelayClient:
    return RelayClient("http://relay.test", client=net.relay_http)


def _record(key: SigningKey, address: str, **extra: object) -> dict:
    return sign_object(key, "vowra/1 record", {"v": 1, "address": address, "ik": key.public_b64, "updated": iso(now()), **extra})


def test_records_are_signed_pinned_and_scoped_to_the_relay_host(net: Net) -> None:
    rc, k = _client(net), SigningKey()
    rc.put_record(_record(k, "a1@relay.test", handle="anna"))
    assert rc.get_record("a1@relay.test")["ik"] == k.public_b64
    assert rc.get_handle("anna")["address"] == "a1@relay.test"
    with pytest.raises(RelayError) as e:
        rc.put_record(_record(SigningKey(), "a1@relay.test"))  # someone else's key for the same address
    assert e.value.status == 409
    with pytest.raises(RelayError):
        rc.put_record(_record(k, "a1@other.test"))
    forged = _record(k, "a2@relay.test")
    forged["display_name"] = "changed after signing"
    with pytest.raises(RelayError):
        rc.put_record(forged)
    with pytest.raises(RelayError) as e:
        rc.put_record(_record(SigningKey(), "a3@relay.test", handle="anna"))
    assert e.value.status == 409
    assert rc.get_handle("nobody") is None


def test_capability_mailboxes_need_the_capability_and_signed_reads(net: Net) -> None:
    rc, key, cap = _client(net), SigningKey(), secrets.token_bytes(32)
    mid = "m_" + secrets.token_hex(16)
    rc.create_mailbox(mid, key, cap=cap)
    with pytest.raises(RelayError) as e:
        rc.deposit(mid, b"x", cap=secrets.token_bytes(32))
    assert e.value.status == 401
    seq = rc.deposit(mid, b"ciphertext", cap=cap)
    with pytest.raises(RelayError) as e:
        rc.read(mid, SigningKey())  # not the mailbox key
    assert e.value.status == 401
    items, more = rc.read(mid, key)
    assert items == [(seq, b"ciphertext")] and not more
    rc.delete_upto(mid, key, seq)
    assert rc.read(mid, key)[0] == []
    with pytest.raises(RelayError) as e:
        rc.deposit(mid, b"x" * (301 * 1024), cap=cap)
    assert e.value.status == 413


def test_signed_reads_cannot_be_replayed(net: Net) -> None:
    rc, key = _client(net), SigningKey()
    mid = "m_" + secrets.token_hex(16)
    rc.create_mailbox(mid, key, cap=secrets.token_bytes(32))
    path = f"/v1/mailboxes/{mid}/deposits?after=0&limit=10"
    headers = rc._signed("GET", path, key)
    assert net.relay_http.get(path, headers=headers).status_code == 200
    assert net.relay_http.get(path, headers=headers).status_code == 401
    other = rc._signed("GET", f"/v1/mailboxes/{mid}/deposits?after=5&limit=10", key)
    assert net.relay_http.get(path, headers=other).status_code == 401  # signature covers the query


def test_intro_mailboxes_need_proof_of_work(net: Net) -> None:
    rc, key = _client(net), SigningKey()
    mid = "m_" + secrets.token_hex(16)
    rc.create_mailbox(mid, key, pow_bits=12)
    r = net.relay_http.post(f"/v1/mailboxes/{mid}/deposits", content=b"x", headers={"vowra-pow": "nope"})
    assert r.status_code == 401
    rc.deposit(mid, b"x", pow_bits=12)


def test_mailbox_creation_is_signed_and_cannot_be_taken_over(net: Net) -> None:
    rc, key = _client(net), SigningKey()
    mid = "m_" + secrets.token_hex(16)
    rc.create_mailbox(mid, key, cap=b"c" * 32)
    with pytest.raises(RelayError) as e:
        rc.create_mailbox(mid, SigningKey(), cap=b"d" * 32)
    assert e.value.status == 409
    with pytest.raises(RelayError):
        rc.create_mailbox(mid, key, cap=b"c" * 32, webhook="http://169.254.169.254/")
