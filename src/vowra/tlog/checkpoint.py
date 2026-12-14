"""Signed checkpoints in the C2SP tlog-checkpoint layout: origin line, tree
size, base64 root hash. Witnesses cosign the same body."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from vowra.crypto.keys import Ed25519KeyPair, verify_ed25519
from vowra.util.canonical import b64


@dataclass(frozen=True)
class CheckpointSignature:
    name: str
    public_key_hex: str
    signature: str


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root_b64: str
    #: The log's own signature first, then witness cosignatures.
    signatures: tuple[CheckpointSignature, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "signatures": [asdict(s) for s in self.signatures]}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Checkpoint:
        sigs = tuple(CheckpointSignature(str(s["name"]), str(s["public_key_hex"]), str(s["signature"])) for s in d.get("signatures", []))
        return cls(str(d["origin"]), int(d["size"]), str(d["root_b64"]), sigs)

    def body(self) -> str:
        return checkpoint_body(self.origin, self.size, self.root_b64)

    def with_signature(self, sig: CheckpointSignature) -> Checkpoint:
        return Checkpoint(self.origin, self.size, self.root_b64, (*self.signatures, sig))


def checkpoint_body(origin: str, size: int, root_b64: str) -> str:
    return f"{origin}\n{size}\n{root_b64}\n"


def sign_checkpoint(origin: str, size: int, root: bytes, key: Ed25519KeyPair) -> Checkpoint:
    root_b64 = b64(root)
    body = checkpoint_body(origin, size, root_b64)
    return Checkpoint(origin, size, root_b64, (CheckpointSignature(origin, key.public_key_hex, key.sign(body)),))


def verify_checkpoint_signature(cp: Checkpoint, name: str, public_key_hex: str) -> bool:
    body = cp.body()
    return any(
        s.name == name and s.public_key_hex == public_key_hex and verify_ed25519(public_key_hex, body, s.signature) for s in cp.signatures
    )


def format_checkpoint(cp: Checkpoint) -> str:
    sigs = "\n".join(f"— {s.name} {s.public_key_hex[:8]}{s.signature}" for s in cp.signatures)
    return f"{cp.body()}\n{sigs}\n"
