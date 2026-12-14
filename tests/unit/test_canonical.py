from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from vowra.util.canonical import b64url, canonical_json, digest_of, from_b64url, hmac_sha256, sha256_hex


def test_sorts_keys_at_every_depth() -> None:
    assert canonical_json({"b": 1, "a": {"d": None, "c": [3, {"z": 1, "y": 2}]}}) == '{"a":{"c":[3,{"y":2,"z":1}],"d":null},"b":1}'


def test_datetimes_become_iso_strings_and_integral_floats_become_ints() -> None:
    assert canonical_json([datetime(2027, 3, 1, tzinfo=UTC), 2.0, 1.5]) == '["2027-03-01T00:00:00.000Z",2,1.5]'


@pytest.mark.parametrize("value", [{"x": float("nan")}, {"x": float("inf")}, {1: "non-string key"}, {"x": object()}])
def test_rejects_values_without_a_single_json_form(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        canonical_json(value)


@given(st.dictionaries(st.text(), st.one_of(st.integers(), st.text(), st.booleans())))
def test_independent_of_key_insertion_order(obj: dict[str, object]) -> None:
    reversed_obj = dict(reversed(list(obj.items())))
    assert canonical_json(obj) == canonical_json(reversed_obj)
    assert digest_of(obj) == digest_of(reversed_obj)


def test_known_sha256_and_hmac_values() -> None:
    assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    # RFC 4231 test case 2
    assert hmac_sha256("Jefe", "what do ya want for nothing?").hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


@given(st.binary())
def test_base64url_round_trip(data: bytes) -> None:
    encoded = b64url(data)
    assert "=" not in encoded
    assert from_b64url(encoded) == data
