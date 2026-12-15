from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag
from hypothesis import given
from hypothesis import strategies as st

from vowra.crypto import channel, pow
from vowra.crypto.handshake import derive_root, direction_keys, open_handshake, seal_handshake
from vowra.crypto.keys import AgreementKey, SigningKey, fingerprint, safety_code, sign_object, verify_object


def test_signed_objects_are_domain_separated_and_tamper_evident() -> None:
    k = SigningKey()
    obj = sign_object(k, "vowra/1 item", {"a": 1, "b": "x"})
    assert verify_object(k.public, "vowra/1 item", obj)
    assert not verify_object(k.public, "vowra/1 record", obj)  # same bytes, other purpose
    assert not verify_object(k.public, "vowra/1 item", {**obj, "a": 2})
    assert not verify_object(SigningKey().public, "vowra/1 item", obj)


def test_safety_code_is_symmetric_digits() -> None:
    a, b = SigningKey().public, SigningKey().public
    code = safety_code(a, b)
    assert code == safety_code(b, a)
    groups = code.split(" ")
    assert len(groups) == 6 and all(len(g) == 5 and g.isdigit() for g in groups)
    assert fingerprint(a) != fingerprint(b)


def test_handshake_seal_binds_recipient_address() -> None:
    ka = AgreementKey()
    body = seal_handshake(ka.public, "alice@relay.test", b"hello")
    assert open_handshake(ka, "alice@relay.test", body) == b"hello"
    with pytest.raises(InvalidTag):
        open_handshake(ka, "mallory@relay.test", body)


def test_both_sides_derive_the_same_directions() -> None:
    ka_a, ka_b, e_a, e_b = AgreementKey(), AgreementKey(), AgreementKey(), AgreementKey()
    secret, h = b"s" * 32, b"h" * 32
    ra = derive_root(inviter=True, my_eph=e_a, my_ka=ka_a, peer_eph=e_b.public, peer_ka=ka_b.public, secret=secret, init_hash=h)
    rb = derive_root(inviter=False, my_eph=e_b, my_ka=ka_b, peer_eph=e_a.public, peer_ka=ka_a.public, secret=secret, init_hash=h)
    assert ra == rb
    ab, ba = direction_keys(ra, "A>B"), direction_keys(ra, "B>A")
    assert ab.mailbox_id != ba.mailbox_id and ab.chain_key != ba.chain_key and ab.deposit_cap != ba.deposit_cap
    other = derive_root(inviter=True, my_eph=e_a, my_ka=ka_a, peer_eph=e_b.public, peer_ka=ka_b.public, secret=b"t" * 32, init_hash=h)
    assert other != ra  # the invite secret is mixed in


@given(st.binary(max_size=70_000))
def test_padding_round_trips_into_buckets(data: bytes) -> None:
    padded = channel.pad(data)
    assert len(padded) in (1024, 4096, 16384, 65536, 262144)
    assert channel.unpad(padded) == data


def test_ratchet_seals_opens_and_is_bound_to_mailbox_and_counter() -> None:
    ck = b"c" * 32
    sender, keys = ck, []
    for _ in range(3):
        mk, sender = channel.step(sender)
        keys.append(mk)
    bodies = [channel.seal("mbx", n, keys[n], f"msg{n}".encode()) for n in range(3)]
    recv = channel.ReceiveChain(ck)
    # out of order: 2 then 0 then 1
    for n in (2, 0, 1):
        assert channel.counter_of(bodies[n]) == n
        assert channel.open_sealed("mbx", recv.key_for(n), bodies[n]) == f"msg{n}".encode()
    with pytest.raises(ValueError):
        recv.key_for(1)  # each key is used once: replays fail
    with pytest.raises(InvalidTag):
        channel.open_sealed("other", keys[0], bodies[0])


def test_receive_chain_limits_skips() -> None:
    with pytest.raises(ValueError):
        channel.ReceiveChain(b"c" * 32).key_for(5000)


def test_proof_of_work() -> None:
    nonce = pow.solve("mbx_1", 10)
    assert pow.check("mbx_1", 10, nonce)
    assert not pow.check("mbx_1", 10, "")
