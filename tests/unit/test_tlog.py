import copy
from typing import Any

import pytest

from vowra.crypto.keys import Ed25519KeyPair
from vowra.identity.identity import IdentityService
from vowra.store.db import Db
from vowra.tlog.checkpoint import Checkpoint, format_checkpoint, sign_checkpoint, verify_checkpoint_signature
from vowra.tlog.log import TransparencyLog
from vowra.tlog.receipts import Recorder, verify_receipt
from vowra.tlog.witness import Witness
from vowra.util.clock import ManualClock


def setup() -> tuple[Db, IdentityService, TransparencyLog, Recorder]:
    db = Db()
    identity = IdentityService(db, ManualClock())
    log = TransparencyLog(db, identity.service_key("log"), "test.vowra/log")
    return db, identity, log, Recorder(db, identity, log)


def record(n: int) -> dict[str, Any]:
    return {
        "type": "decision", "decision_id": f"dec_{n}", "component": "pdp", "phase": "admit", "interaction_id": "ixn_1",
        "contract": "meet@1", "op": "ask_availability", "primitive": "ask", "result": "allow", "inputs_hash": "00",
        "at": "2027-03-01T09:00:00.000Z",
    }  # fmt: skip


def test_checkpoints_are_signed_by_the_log_key_only() -> None:
    k = Ed25519KeyPair.generate()
    cp = sign_checkpoint("o", 3, b"\x01" * 32, k)
    assert verify_checkpoint_signature(cp, "o", k.public_key_hex)
    assert not verify_checkpoint_signature(cp, "other", k.public_key_hex)
    assert not verify_checkpoint_signature(Checkpoint(cp.origin, 4, cp.root_b64, cp.signatures), "o", k.public_key_hex)
    assert not verify_checkpoint_signature(cp, "o", Ed25519KeyPair.generate().public_key_hex)
    assert Checkpoint.from_dict(cp.to_dict()) == cp
    assert format_checkpoint(cp).startswith("o\n3\n")


def test_receipts_verify_end_to_end_for_every_owner_concerned() -> None:
    _, _, log, recorder = setup()
    for i in range(5):
        recorder.record(record(i), "pdp", ["own_a", "own_b"])
    for owner in ["own_a", "own_b"]:
        rs = recorder.receipts_of(owner)
        assert len(rs) == 5
        for r in rs:
            assert verify_receipt(recorder.with_proof(r), log.origin, log.public_key_hex).ok


def test_receipts_detect_tampering() -> None:
    _, _, log, recorder = setup()
    recorder.record(record(1), "pdp", ["own_a"])
    recorder.record(record(2), "pdp", ["own_a"])
    r = recorder.with_proof(recorder.receipts_of("own_a")[0])

    def tampered(fn: Any) -> dict[str, Any]:
        x = copy.deepcopy(r)
        fn(x)
        return x

    cases = [
        tampered(lambda x: x["entry"]["record"].update(result="refuse")),
        tampered(lambda x: x.update(salt="00")),
        tampered(lambda x: x.update(inclusion_proof=[])),
        tampered(lambda x: x["checkpoint"].update(size=9)),
        tampered(lambda x: x.update(log_index=1)),
        tampered(lambda x: x.pop("salt")),
    ]
    for case in cases:
        assert not verify_receipt(case, log.origin, log.public_key_hex).ok
    assert not verify_receipt(r, log.origin, Ed25519KeyPair.generate().public_key_hex).ok


def test_only_salted_commitments_go_into_the_public_log() -> None:
    db, _, _, recorder = setup()
    recorder.record(record(1), "pdp", ["own_a"])
    rows = db.fetchall("SELECT commitment FROM log_leaves")
    assert len(rows) == 1
    assert len(rows[0]["commitment"]) == 64
    assert "dec_1" not in rows[0]["commitment"]


def test_receipts_are_not_written_when_the_transaction_rolls_back() -> None:
    db, _, log, recorder = setup()
    with pytest.raises(RuntimeError), db.transaction():
        recorder.record(record(1), "pdp", ["own_a"])
        raise RuntimeError("abort t*")
    assert log.size() == 0
    assert recorder.receipts_of("own_a") == []
    # The leaf cache must not keep the rolled-back leaf.
    recorder.record(record(2), "pdp", ["own_a"])
    r = recorder.with_proof(recorder.receipts_of("own_a")[0])
    assert verify_receipt(r, log.origin, log.public_key_hex).ok


def test_witness_cosigns_only_consistent_checkpoints() -> None:
    _, _, log, recorder = setup()
    w = Witness("witness-1", log.origin, log.public_key_hex)
    recorder.record(record(1), "pdp", ["a"])
    recorder.record(record(2), "pdp", ["a"])
    first = w.cosign(log.checkpoint(), [])
    assert first.ok and first.cosigned is not None
    assert verify_checkpoint_signature(first.cosigned, "witness-1", w.public_key_hex)
    old = log.size()
    recorder.record(record(3), "pdp", ["a"])
    assert w.cosign(log.checkpoint(), log.consistency(old)).ok
    assert w.last_size() == 3


def test_witness_refuses_forked_or_shrunk_history_and_forged_signatures() -> None:
    _, identity, log, recorder = setup()
    w = Witness("w", log.origin, log.public_key_hex)
    recorder.record(record(1), "pdp", ["x"])
    recorder.record(record(2), "pdp", ["x"])
    assert w.cosign(log.checkpoint(), []).ok
    # Same log key, different history: a split view.
    fork = TransparencyLog(Db(), identity.service_key("log"), log.origin)
    for h in ("ab", "cd", "ef"):
        fork.append(h * 32)
    forked = w.cosign(fork.checkpoint(), fork.consistency(2))
    assert (forked.ok, forked.reason) == (False, "inconsistent with the last checkpoint")
    assert w.cosign(fork.checkpoint(), ["!!not base64"]).reason == "malformed proof"
    shrunk = TransparencyLog(Db(), identity.service_key("log"), log.origin)
    shrunk.append("ab" * 32)
    assert w.cosign(shrunk.checkpoint(), []).reason == "tree shrank"
    forged = sign_checkpoint(log.origin, 3, b"\x00" * 32, Ed25519KeyPair.generate())
    assert w.cosign(forged, []).reason == "bad log signature"


def test_log_rejects_unknown_leaves() -> None:
    _, _, log, recorder = setup()
    recorder.record(record(1), "pdp", ["a"])
    assert len(log.leaf_hash_at(0)) == 32
    with pytest.raises(IndexError):
        log.leaf_hash_at(5)
    assert log.checkpoint_body_for(1) == log.checkpoint().body()
