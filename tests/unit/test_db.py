from datetime import UTC, datetime
from typing import Any

import pytest

from vowra.store.db import Db


def test_stores_finds_by_index_in_insertion_order_and_deletes() -> None:
    db = Db()
    db.put("t", "1", {"v": 1}, k1="a")
    db.put("t", "2", {"v": 2}, k1="a", k2="x")
    db.put("t", "3", {"v": 3}, k1="b")
    db.put("t", "1", {"v": 10}, k1="a")  # update keeps original order
    assert [d["v"] for d in db.find("t", k1="a")] == [10, 2]
    assert [d["v"] for d in db.find("t", k2="x")] == [2]
    db.delete("t", "2")
    assert db.get("t", "2") is None


def test_rolls_back_a_failed_transaction_completely() -> None:
    db = Db()
    with pytest.raises(RuntimeError), db.transaction():
        db.put("t", "1", {})
        raise RuntimeError("boom")
    assert db.get("t", "1") is None
    assert not db.in_transaction


def test_rolls_back_only_the_inner_savepoint() -> None:
    db = Db()
    with db.transaction():
        db.put("t", "outer", {})
        with pytest.raises(RuntimeError), db.transaction():
            db.put("t", "inner", {})
            raise RuntimeError("inner")
    assert db.get("t", "outer") is not None
    assert db.get("t", "inner") is None


class _Awaitable:
    def __await__(self) -> Any:
        yield


def test_refuses_async_transaction_callbacks_and_rolls_back() -> None:
    db = Db()

    def fn() -> Any:
        db.put("t", "1", {})
        return _Awaitable()

    with pytest.raises(TypeError, match="synchronous"):
        db.tx(fn)
    assert db.get("t", "1") is None


def test_each_nonce_once_per_scope() -> None:
    db = Db()
    now = datetime.now(UTC)
    assert db.use_nonce("s", "n", now)
    assert not db.use_nonce("s", "n", now)
    assert db.use_nonce("other", "n", now)


def test_insert_once_never_overwrites() -> None:
    db = Db()
    assert db.insert_once("t", "1", {"v": 1})
    assert not db.insert_once("t", "1", {"v": 2})
    assert db.get("t", "1") == {"v": 1}


def test_meta_and_persistence_across_reopen(tmp_path: Any) -> None:
    path = str(tmp_path / "v.db")
    db = Db(path)
    db.set_meta("k", "1")
    db.set_meta("k", "2")
    db.put("t", "a", {"v": 1})
    db.close()
    db2 = Db(path)
    assert db2.get_meta("k") == "2"
    assert db2.get_meta("missing") is None
    db2.put("t", "b", {"v": 2})
    assert [d["v"] for d in db2.find("t")] == [1, 2]
    db2.close()
