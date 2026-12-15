from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from starlette.testclient import TestClient

from vowra.node.core import Node, NodeConfig
from vowra.node.keystore import Sealer, StaticKeyProvider
from vowra.node.store import Store
from vowra.relay.app import create_relay_app
from vowra.relay.client import RelayClient
from vowra.relay.store import RelayStore

RELAY = "http://relay.test"


@dataclass
class Net:
    relay_store: RelayStore
    relay_http: TestClient
    nodes: list[Node] = field(default_factory=list)

    def node(self, base_url: str = "http://node.test", **cfg: Any) -> Node:
        n = Node(
            Store(),
            Sealer(StaticKeyProvider()),
            NodeConfig(base_url=base_url, relay_url=RELAY, pow_bits=8, **cfg),
            relay=RelayClient(RELAY, client=self.relay_http),
        )
        self.nodes.append(n)
        return n

    def settle(self, rounds: int = 4) -> None:
        for _ in range(rounds):
            for n in self.nodes:
                n.flush_outbox()
                n.pump()


@dataclass
class Pair:
    net: Net
    na: Node
    nb: Node
    alice: dict[str, Any]
    bob: dict[str, Any]
    a_contact: str  # Bob, as Alice's contact
    b_contact: str  # Alice, as Bob's contact
    muse: dict[str, Any]  # Alice's agent
    claude: dict[str, Any]  # Bob's agent


@pytest.fixture
def net() -> Iterator[Net]:
    store = RelayStore()
    with TestClient(create_relay_app(store, host="relay.test", public_url="http://relay.test"), base_url=RELAY) as http:
        yield Net(store, http)


def make_pair(net: Net, a_preset: str = "friend", b_preset: str = "friend") -> Pair:
    na, nb = net.node("http://a.test"), net.node("http://b.test")
    alice = na.create_account("Alice", handle="alice")
    bob = nb.create_account("Bob", handle="bob")
    inv = na.create_invite(alice["id"], preset=a_preset)
    nb.connect(bob["id"], link=inv["link"], preset=b_preset)
    net.settle()
    (ca,) = na.owner_contacts(alice["id"])
    (cb,) = nb.owner_contacts(bob["id"])
    assert ca["state"] == cb["state"] == "active"
    return Pair(
        net, na, nb, alice, bob, ca["contact_id"], cb["contact_id"], na.create_agent(alice["id"], "Alice's Muse"), nb.create_agent(bob["id"], "Bob's Claude")
    )


@pytest.fixture
def pair(net: Net) -> Pair:
    return make_pair(net)
