import pytest

from vowra.crypto.keys import Ed25519KeyPair, verify_ed25519


def test_signs_and_verifies() -> None:
    k = Ed25519KeyPair.generate()
    sig = k.sign("hello")
    assert verify_ed25519(k.public_key_hex, "hello", sig)
    assert not verify_ed25519(k.public_key_hex, "hellO", sig)


def test_rejects_a_signature_from_another_key() -> None:
    a, b = Ed25519KeyPair.generate(), Ed25519KeyPair.generate()
    assert not verify_ed25519(b.public_key_hex, "m", a.sign("m"))


def test_restores_the_same_key_from_its_seed() -> None:
    k = Ed25519KeyPair.generate()
    r = Ed25519KeyPair.from_seed_hex(k.seed_hex())
    assert r.public_key_hex == k.public_key_hex
    assert verify_ed25519(k.public_key_hex, "x", r.sign("x"))


def test_rfc8032_test_vector_1() -> None:
    k = Ed25519KeyPair.from_seed_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert k.public_key_hex == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def test_malformed_input_returns_false_and_never_raises() -> None:
    assert verify_ed25519("zz", "m", "sig") is False
    assert verify_ed25519("00" * 32, "m", "!!!") is False
    with pytest.raises(ValueError):
        Ed25519KeyPair.from_seed_hex("00")


def test_repr_never_shows_the_seed() -> None:
    k = Ed25519KeyPair.generate()
    assert k.seed_hex() not in repr(k)
