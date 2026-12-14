import hashlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from vowra.tlog.merkle import (
    EMPTY_ROOT,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    node_hash,
    root_of,
    verify_consistency,
    verify_inclusion,
)


def leaves(n: int) -> list[bytes]:
    return [leaf_hash(f"leaf-{i}".encode()) for i in range(n)]


def test_empty_tree_is_sha256_of_nothing() -> None:
    assert hashlib.sha256(b"").digest() == EMPTY_ROOT == root_of([])


def test_leaf_and_node_domains_are_separate() -> None:
    assert leaf_hash(b"aa") != node_hash(b"a", b"a")


def test_unbalanced_trees_split_at_the_largest_power_of_two() -> None:
    l = leaves(3)  # noqa: E741
    assert root_of(l) == node_hash(node_hash(l[0], l[1]), l[2])


def test_every_inclusion_proof_verifies_up_to_40_leaves() -> None:
    for n in range(1, 41):
        l = leaves(n)  # noqa: E741
        root = root_of(l)
        for i in range(n):
            assert verify_inclusion(i, n, l[i], inclusion_proof(l, i), root), (n, i)


def test_every_consistency_proof_verifies_up_to_30_leaves() -> None:
    for n in range(1, 31):
        l = leaves(n)  # noqa: E741
        for m in range(n + 1):
            assert verify_consistency(m, n, root_of(l[:m]), root_of(l), consistency_proof(l, m)), (m, n)


@given(st.integers(2, 64), st.integers(0, 10_000), st.integers(0, 10_000))
def test_rejects_a_proof_for_another_leaf_index_or_root(n: int, a: int, b: int) -> None:
    l = leaves(n)  # noqa: E741
    i, j = a % n, b % n
    proof, root = inclusion_proof(l, i), root_of(l)
    if i != j:
        assert not verify_inclusion(j, n, l[i], proof, root)
    assert not verify_inclusion(i, n, leaf_hash(b"forged"), proof, root)
    assert not verify_inclusion(i, n, l[i], proof, leaf_hash(b"other root"))


@given(st.integers(1, 40), st.integers(1, 40), st.integers(0, 10_000))
def test_rejects_consistency_with_a_rewritten_history(m0: int, extra: int, k: int) -> None:
    n = m0 + extra
    l = leaves(n)  # noqa: E741
    rewritten = list(l)
    rewritten[k % m0] = leaf_hash(b"rewritten")
    # The operator presents the rewritten tree as an extension of the old one.
    assert not verify_consistency(m0, n, root_of(l[:m0]), root_of(rewritten), consistency_proof(rewritten, m0))


def test_rejects_out_of_range_indexes_and_sizes() -> None:
    l = leaves(4)  # noqa: E741
    with pytest.raises(IndexError):
        inclusion_proof(l, 4)
    with pytest.raises(IndexError):
        consistency_proof(l, 5)
    assert not verify_inclusion(5, 4, l[0], [], root_of(l))
    assert not verify_consistency(5, 4, root_of(l), root_of(l), [])
    assert not verify_consistency(2, 4, root_of(l[:2]), root_of(l), [])
    assert verify_consistency(0, 4, EMPTY_ROOT, root_of(l), [])
