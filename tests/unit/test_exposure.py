from hypothesis import given
from hypothesis import strategies as st

from vowra.exposure.accountant import ExposureAccountant, LedgerKey
from vowra.store.db import Db
from vowra.util.clock import DAY, ManualClock


def setup() -> tuple[ManualClock, ExposureAccountant]:
    clock = ManualClock()
    return clock, ExposureAccountant(Db(), clock)


def key(recipient: str = "alice", class_key: str = "meet@1/availability") -> LedgerKey:
    return LedgerKey("bob", recipient, class_key)


def test_atoms_are_a_set_union_so_repeats_are_free() -> None:
    _, acc = setup()
    assert acc.commit_atoms(key(), ["c1", "c2"]) == 2
    assert acc.commit_atoms(key(), ["c2", "c3", "c3"]) == 1
    assert acc.committed(key(), "atoms") == 3
    assert acc.new_atoms(key(), ["c1", "c4"]) == ["c4"]


@given(st.lists(st.lists(st.integers(0, 40).map(str), max_size=6), max_size=12))
def test_monotone_and_subadditive_over_any_sequence(answers: list[list[str]]) -> None:
    _, acc = setup()
    previous, sum_of_parts = 0.0, 0
    for a in answers:
        acc.commit_atoms(key(), a)
        now = acc.committed(key(), "atoms")
        assert now >= previous
        previous = now
        sum_of_parts += len(set(a))
    assert previous <= sum_of_parts
    assert previous == len({x for a in answers for x in a})


def test_sums_bits() -> None:
    _, acc = setup()
    k = key(class_key="meet@1/meeting_format")
    acc.commit_bits(k, 1.5)
    acc.commit_bits(k, 1.5)
    assert acc.committed(k, "bits") == 3


def test_in_flight_reservations_count_against_the_remaining_allotment() -> None:
    _, acc = setup()
    assert acc.reserve("ixn_1", key(), "atoms", 10, 6)
    assert not acc.reserve("ixn_2", key(), "atoms", 10, 6)
    assert acc.remaining(key(), "atoms", 10) == 4
    acc.release("ixn_1")
    assert acc.reserve("ixn_2", key(), "atoms", 10, 6)


def test_each_contacts_ledger_is_separate() -> None:
    _, acc = setup()
    acc.commit_atoms(key("carol"), ["c1", "c2", "c3"])
    assert acc.remaining(key("alice"), "atoms", 5) == 5


def test_resets_each_iso_week() -> None:
    clock, acc = setup()
    acc.commit_atoms(key(), ["c1"])
    before = acc.epoch()
    clock.advance(7 * DAY)
    assert acc.epoch() != before
    assert acc.committed(key(), "atoms") == 0


def test_ledger_view_lists_both_measures() -> None:
    _, acc = setup()
    acc.commit_atoms(key(), ["c1", "c2"])
    acc.commit_bits(key(class_key="meet@1/meeting_format"), 2)
    rows = {(r.class_key, r.measure): r.committed for r in acc.ledger_of("bob")}
    assert rows == {("meet@1/availability", "atoms"): 2, ("meet@1/meeting_format", "bits"): 2}
