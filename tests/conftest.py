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


NOTHING = {"shares": [], "unsure": False, "prompted_by": "owner"}  # a declaration that shares nothing about anyone


def mark_known(node: Node, account_id: str, contact_id: str) -> None:
    """As if the owner already approved a first message to this contact, so that tests about other things skip that step."""
    node._store_item(account_id, contact_id, "out", "sent", {"id": "itm_first", "type": "message", "relationship_id": contact_id, "parts": []})


def make_pair(net: Net, a_preset: str = "friend", b_preset: str = "friend", *, private: bool = False, new: bool = False) -> Pair:
    na, nb = net.node("http://a.test"), net.node("http://b.test")
    alice = na.create_account("Alice", handle="alice")
    bob = nb.create_account("Bob", handle="bob")
    inv = na.create_invite(alice["id"], preset=a_preset)
    nb.connect(bob["id"], link=inv["link"], preset=b_preset)
    net.settle()
    (ca,) = na.owner_contacts(alice["id"])
    (cb,) = nb.owner_contacts(bob["id"])
    assert ca["state"] == cb["state"] == "active"
    if not new:
        mark_known(na, alice["id"], ca["contact_id"])
        mark_known(nb, bob["id"], cb["contact_id"])
    muse = na.create_agent(alice["id"], "Alice's Muse", name="muse", private_access=private)
    claude = nb.create_agent(bob["id"], "Bob's Claude", name="claude", private_access=private)
    net.settle()
    return Pair(net, na, nb, alice, bob, ca["contact_id"], cb["contact_id"], muse, claude)


@pytest.fixture
def pair(net: Net) -> Pair:
    return make_pair(net)
