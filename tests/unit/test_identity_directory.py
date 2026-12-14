import json

import pytest

from tests.helpers import World
from tests.helpers import raises_code as code
from vowra.crypto.keys import Ed25519KeyPair
from vowra.util.clock import DAY


def test_registers_owners_with_a_valid_key_only_and_keeps_service_keys_stable(world: World) -> None:
    with code("invalid_request"):
        world.app.identity.register_owner("X", "abc")
    with code("invalid_request"):
        world.app.identity.register_owner("   ", Ed25519KeyPair.generate().public_key_hex)
    keys = world.app.identity.service_public_keys()
    assert len(keys) == 6
    assert world.app.identity.service_key("pdp").public_key_hex == keys["pdp"]


def test_a_key_registers_only_once(world: World) -> None:
    k = Ed25519KeyPair.generate()
    world.app.identity.register_owner("A", k.public_key_hex)
    with code("conflict"):
        world.app.identity.register_owner("B", k.public_key_hex)


def test_service_keys_survive_a_restart(tmp_path: object) -> None:
    path = str(tmp_path / "v.db")  # type: ignore[operator]
    w1 = World(db_path=path)
    keys = w1.app.identity.service_public_keys()
    w1.close()
    w2 = World(db_path=path)
    assert w2.app.identity.service_public_keys() == keys
    w2.close()


def test_stores_only_the_hash_of_a_connection_token(world: World) -> None:
    alice = world.person("Alice")
    agent = world.app.identity.create_agent(alice.id, "a", "hosted")
    conn, token = world.app.identity.create_connection(alice.id, agent.id)
    assert token not in json.dumps(world.app.db.get("connection", conn.id))
    assert world.app.identity.authenticate_connection(token).agent.id == agent.id
    with code("auth"):
        world.app.identity.authenticate_connection(token + "x")


def test_stops_authenticating_revoked_connections_and_agents(world: World) -> None:
    alice = world.person("Alice")
    a = world.agent(alice)
    world.app.console.revoke_agent(alice.id, a.agent_id)
    with code("auth"):
        a.auth()
    assert [x["revoked"] for x in world.app.console.agents(alice.id)] == [True]


def test_one_owner_cannot_connect_or_revoke_another_owners_agent(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    agent = world.app.identity.create_agent(alice.id, "a", "hosted")
    with code("not_permitted"):
        world.app.identity.create_connection(bob.id, agent.id)
    with code("not_found"):
        world.app.console.revoke_agent(bob.id, agent.id)


def test_requires_a_key_for_sdk_agents(world: World) -> None:
    alice = world.person("Alice")
    with code("invalid_request"):
        world.app.identity.create_agent(alice.id, "sdk", "sdk")
    assert world.app.identity.create_agent(alice.id, "sdk", "sdk", Ed25519KeyPair.generate().public_key_hex).assurance == "sdk-key"


def test_revocation_epoch_advances_once_per_object(world: World) -> None:
    alice = world.person("Alice")
    e0 = world.app.identity.epoch()
    world.app.identity.revoke("grant", "g1", alice.id)
    world.app.identity.revoke("grant", "g1", alice.id)
    assert world.app.identity.epoch() == e0 + 1


def test_unknown_owner_and_agent(world: World) -> None:
    with code("not_found"):
        world.app.identity.get_owner("own_nobody")
    with code("not_found"):
        world.app.identity.get_agent("agt_nobody")


def test_invitation_gives_distinct_pairwise_ids_per_side(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    a_sees_b, b_sees_a = world.connect(alice, bob)
    assert a_sees_b != b_sees_a
    assert bob.id not in a_sees_b and alice.id not in b_sees_a
    resolved = world.app.directory.resolve_contact(alice.id, a_sees_b)
    assert resolved is not None and resolved[1] == bob.id
    # A pid resolves only for the person it was issued to.
    assert world.app.directory.resolve_contact(bob.id, a_sees_b) is None
    assert world.app.directory.resolve_contact(world.person("Carol").id, a_sees_b) is None


def test_each_contact_sees_a_different_pid_for_the_same_person(world: World) -> None:
    alice = world.person("Alice")
    _, bob_sees_alice = world.connect(alice, world.person("Bob"))
    _, carol_sees_alice = world.connect(alice, world.person("Carol"))
    assert bob_sees_alice != carol_sees_alice


def test_refuses_used_expired_unknown_and_self_invitations_without_saying_which(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    inv = world.app.console.create_invitation(alice.id, ["meet@1"])
    with code("invalid_request"):
        world.app.console.accept_invitation(alice.id, inv["token"])
    world.app.console.accept_invitation(bob.id, inv["token"])
    for token, who in [(inv["token"], "Carol"), ("vwi_nope", "Dan")]:
        with code("not_permitted") as e:
            world.app.console.accept_invitation(world.person(who).id, token)
        assert e.value.message == "invitation is not valid"
    late = world.app.console.create_invitation(alice.id, ["meet@1"], 1)
    world.clock.advance(2 * DAY)
    with code("not_permitted"):
        world.app.console.accept_invitation(world.person("Erin").id, late["token"])


@pytest.mark.parametrize("contracts", [["nope@1"], "meet@1", [1]])
def test_invitations_name_known_contracts(world: World, contracts: object) -> None:
    with code("invalid_request"):
        world.app.console.create_invitation(world.person("A").id, contracts)  # type: ignore[arg-type]


def test_refuses_a_second_relationship_between_the_same_people(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    world.connect(alice, bob)
    with code("conflict"):
        world.connect(bob, alice)


def test_ending_a_relationship_ends_it_for_both_sides(world: World) -> None:
    alice, bob = world.person("Alice"), world.person("Bob")
    a_sees_b, _ = world.connect(alice, bob)
    world.app.console.end_relationship(alice.id, a_sees_b)
    assert [c["status"] for c in world.app.console.contacts(bob.id)] == ["ended"]
    with code("not_found"):
        world.app.console.end_relationship(alice.id, "pid_nobody")
