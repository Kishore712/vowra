"""HPKE sealing for handshakes and the derivation of relationship keys
(spec §5)."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vowra.crypto.keys import AgreementKey, SigningKey
from vowra.util import b64e

_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
HANDSHAKE_PREFIX = b"\x01"


def hkdf(ikm: bytes, info: str, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info.encode()).derive(ikm)


def seal_handshake(recipient_ka: bytes, recipient_address: str, plaintext: bytes) -> bytes:
    pk = x25519.X25519PublicKey.from_public_bytes(recipient_ka)
    return HANDSHAKE_PREFIX + _SUITE.encrypt(plaintext, pk, ("vowra/1 handshake\n" + recipient_address).encode())


def open_handshake(ka: AgreementKey, own_address: str, body: bytes) -> bytes:
    if not body.startswith(HANDSHAKE_PREFIX):
        raise ValueError("not a handshake envelope")
    return _SUITE.decrypt(body[1:], ka.private_key, ("vowra/1 handshake\n" + own_address).encode())


@dataclass(frozen=True)
class DirectionKeys:
    chain_key: bytes
    mailbox_id: str
    mailbox_key: SigningKey
    deposit_cap: bytes


def derive_root(*, inviter: bool, my_eph: AgreementKey, my_ka: AgreementKey, peer_eph: bytes, peer_ka: bytes, secret: bytes, init_hash: bytes) -> bytes:
    """`inviter` is party A (the one whose intro mailbox received hs_init)."""
    # Both sides compute DH(eA,eB) || DH(eA,KA_B) || DH(KA_A,eB), in that order.
    ee = my_eph.dh(peer_eph)
    dh = ee + my_eph.dh(peer_ka) + my_ka.dh(peer_eph) if inviter else ee + my_ka.dh(peer_eph) + my_eph.dh(peer_ka)
    return hkdf(dh + secret, "vowra/1 root", salt=init_hash)


def direction_keys(root: bytes, direction: str) -> DirectionKeys:
    return DirectionKeys(
        chain_key=hkdf(root, f"vowra/1 chain:{direction}"),
        mailbox_id="m_" + b64e(hkdf(root, f"vowra/1 mailbox:{direction}", 16)),
        mailbox_key=SigningKey(hkdf(root, f"vowra/1 mailbox-key:{direction}")),
        deposit_cap=hkdf(root, f"vowra/1 deposit:{direction}"),
    )
