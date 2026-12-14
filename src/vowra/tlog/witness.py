"""An independent witness. It cosigns a checkpoint only if
a consistency proof shows the new tree extends the last one it saw, so an
operator that rewrote history, or showed different histories to different
people, cannot get a cosignature."""

from __future__ import annotations

from dataclasses import dataclass

from vowra.crypto.keys import Ed25519KeyPair
from vowra.tlog.checkpoint import Checkpoint, CheckpointSignature, verify_checkpoint_signature
from vowra.tlog.merkle import verify_consistency
from vowra.util.canonical import from_b64


@dataclass(frozen=True)
class WitnessResult:
    ok: bool
    cosigned: Checkpoint | None = None
    reason: str = ""


class Witness:
    def __init__(self, name: str, log_name: str, log_key_hex: str, key: Ed25519KeyPair | None = None) -> None:
        self.name = name
        self._key = key or Ed25519KeyPair.generate()
        self._log_name = log_name
        self._log_key_hex = log_key_hex
        self._last_size = 0
        self._last_root = ""

    @property
    def public_key_hex(self) -> str:
        return self._key.public_key_hex

    def last_size(self) -> int:
        return self._last_size

    def cosign(self, cp: Checkpoint, proof_b64: list[str]) -> WitnessResult:
        if not verify_checkpoint_signature(cp, self._log_name, self._log_key_hex):
            return WitnessResult(False, reason="bad log signature")
        if cp.size < self._last_size:
            return WitnessResult(False, reason="tree shrank")
        if self._last_size > 0:
            try:
                proof = [from_b64(p) for p in proof_b64]
            except ValueError:
                return WitnessResult(False, reason="malformed proof")
            if not verify_consistency(self._last_size, cp.size, from_b64(self._last_root), from_b64(cp.root_b64), proof):
                return WitnessResult(False, reason="inconsistent with the last checkpoint")
        self._last_size, self._last_root = cp.size, cp.root_b64
        sig = CheckpointSignature(self.name, self._key.public_key_hex, self._key.sign(cp.body()))
        return WitnessResult(True, cosigned=cp.with_signature(sig))
