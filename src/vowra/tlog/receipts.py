"""Signs records with the producing component's key, appends a salted
commitment to the Transparency Log and stores a receipt for every owner the
event concerns. Always called inside the caller's t* transaction."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from vowra.crypto.keys import verify_ed25519
from vowra.identity.identity import IdentityService, ServiceComponent
from vowra.store.db import Db
from vowra.tlog.checkpoint import Checkpoint, verify_checkpoint_signature
from vowra.tlog.log import TransparencyLog
from vowra.tlog.merkle import leaf_hash, verify_inclusion
from vowra.util.canonical import canonical_json, from_b64, sha256_hex
from vowra.util.ids import new_id

#: A log record: a plain dict with a "type" of decision, effect, release or consent.
LogRecord = dict[str, Any]


def commitment_of(entry: dict[str, Any], salt: str) -> str:
    return sha256_hex(salt + canonical_json(entry))


@dataclass(frozen=True)
class ReceiptCheck:
    ok: bool
    reason: str = ""


class Recorder:
    def __init__(self, db: Db, identity: IdentityService, log: TransparencyLog) -> None:
        self.db = db
        self.identity = identity
        self.log = log

    def record(self, record: LogRecord, signer: ServiceComponent, owner_ids: list[str]) -> tuple[int, dict[str, Any]]:
        key = self.identity.service_key(signer)
        entry = {
            "record": record,
            "signer": signer,
            "signer_public_key_hex": key.public_key_hex,
            "signature": key.sign(canonical_json(record)),
        }
        salt = secrets.token_hex(16)
        with self.db.transaction():
            index = self.log.append(commitment_of(entry, salt))
            for owner_id in dict.fromkeys(owner_ids):
                rid = new_id("rcp")
                self.db.put(
                    "receipt", rid, {"id": rid, "owner_id": owner_id, "log_index": index, "entry": entry, "salt": salt}, k1=owner_id
                )
        return index, entry

    def receipts_of(self, owner_id: str) -> list[dict[str, Any]]:
        return self.db.find("receipt", k1=owner_id)

    def with_proof(self, receipt: dict[str, Any]) -> dict[str, Any]:
        cp = self.log.checkpoint()
        return {**receipt, "checkpoint": cp.to_dict(), "inclusion_proof": self.log.inclusion(int(receipt["log_index"]), cp.size)}


def verify_receipt(r: dict[str, Any], log_name: str, log_public_key_hex: str) -> ReceiptCheck:
    """Verifies a receipt end to end using only public keys: the component's
    signature on the record, the commitment, inclusion in the tree and the
    log's signature on the checkpoint. Runs on the owner's side (SDK)."""
    try:
        entry = r["entry"]
        if not verify_ed25519(entry["signer_public_key_hex"], canonical_json(entry["record"]), entry["signature"]):
            return ReceiptCheck(False, "record signature invalid")
        cp = Checkpoint.from_dict(r["checkpoint"])
        if not verify_checkpoint_signature(cp, log_name, log_public_key_hex):
            return ReceiptCheck(False, "checkpoint signature invalid")
        leaf = leaf_hash(bytes.fromhex(commitment_of(entry, r["salt"])))
        proof = [from_b64(p) for p in r["inclusion_proof"]]
        ok = verify_inclusion(int(r["log_index"]), cp.size, leaf, proof, from_b64(cp.root_b64))
    except (KeyError, TypeError, ValueError):
        return ReceiptCheck(False, "malformed receipt")
    return ReceiptCheck(True) if ok else ReceiptCheck(False, "not included in the log")
