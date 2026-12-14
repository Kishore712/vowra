import pytest

from tests.helpers import World
from tests.helpers import raises_code as code


def test_requires_a_budget_for_each_disclosed_data_class(world: World) -> None:
    bob = world.person("Bob")
    _, b_sees_a = world.connect(world.person("Alice"), bob)
    with code("invalid_request"):
        world.app.console.grant(bob.id, contact=b_sees_a, contract="meet@1", ops=["ask_availability"])


@pytest.mark.parametrize("ops", [["drop_tables"], [], ["create_calendar_event"]])
def test_rejects_unknown_ops_empty_grants_and_trigger_only_ops(world: World, ops: list[str]) -> None:
    bob = world.person("Bob")
    _, b_sees_a = world.connect(world.person("Alice"), bob)
    with code("invalid_request"):
        world.app.console.grant(bob.id, contact=b_sees_a, contract="meet@1", ops=ops)


@pytest.mark.parametrize("budget", [-1, float("nan"), float("inf"), True, "10"])
def test_rejects_bad_budget_values(world: World, budget: object) -> None:
    bob = world.person("Bob")
    _, b_sees_a = world.connect(world.person("Alice"), bob)
    with code("invalid_request"):
        world.app.console.grant(bob.id, contact=b_sees_a, contract="meet@1", ops=["ask_availability"], budgets={"availability": budget})  # type: ignore[dict-item]


def test_unknown_contract_and_contact(world: World) -> None:
    bob = world.person("Bob")
    _, b_sees_a = world.connect(world.person("Alice"), bob)
    with code("invalid_request"):
        world.app.console.grant(bob.id, contact=b_sees_a, contract="nope@1", ops=["x"])
    with code("not_found"):
        world.app.console.grant(bob.id, contact="pid_nobody", contract="meet@1", ops=["ask_availability"])


def test_per_contact_allotments_stay_within_the_coalition_budget(world: World) -> None:
    bob = world.person("Bob")
    world.app.console.set_coalition_budget(bob.id, "meet@1/availability", 40)
    _, a = world.connect(world.person("Alice"), bob)
    _, c = world.connect(world.person("Carol"), bob)
    world.grant_meet(bob, a, availability=30)
    with code("conflict"):
        world.grant_meet(bob, c, availability=20)
    world.grant_meet(bob, c, availability=10)


def test_a_new_grant_replaces_the_contacts_earlier_one(world: World) -> None:
    bob = world.person("Bob")
    world.app.console.set_coalition_budget(bob.id, "meet@1/availability", 30)
    _, a = world.connect(world.person("Alice"), bob)
    g1 = world.grant_meet(bob, a, availability=20)
    g2 = world.grant_meet(bob, a, availability=30)
    assert g2.version == 2
    assert not world.app.authority.is_active(g1)


def test_coalition_budget_cannot_drop_below_what_is_allotted(world: World) -> None:
    bob = world.person("Bob")
    _, a = world.connect(world.person("Alice"), bob)
    world.grant_meet(bob, a, availability=24)
    with code("conflict"):
        world.app.console.set_coalition_budget(bob.id, "meet@1/availability", 10)
    with code("invalid_request"):
        world.app.console.set_coalition_budget(bob.id, "meet@1/availability", -1)


def test_revokes_immediately_and_only_by_the_grantor(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    _, a = world.connect(alice, bob)
    g = world.grant_meet(bob, a)
    with code("not_found"):
        world.app.console.revoke_grant(alice.id, g.id)
    world.app.console.revoke_grant(bob.id, g.id)
    assert world.app.authority.active_grant(bob.id, alice.id, "meet@1") is None


def test_validates_deny_norm_names(world: World) -> None:
    bob = world.person("Bob")
    with code("invalid_request"):
        world.app.console.add_deny_norm(bob.id, "availability")
    world.app.console.add_deny_norm(bob.id, "meet@1/meeting_format")
    assert len(world.app.authority.norms_of(bob.id)) == 1


def test_no_grant_on_an_ended_relationship(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    _, a = world.connect(alice, bob)
    world.app.console.end_relationship(bob.id, a)
    with code("conflict"):
        world.grant_meet(bob, a)
