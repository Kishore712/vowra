from collections.abc import Iterator
from typing import Any

import pytest

from tests.helpers import Person, World
from tests.helpers import raises_code as code
from vowra.consent.consent import consent_message, describe_proposal, digest_proposal
from vowra.util.clock import HOUR


def obj(revision: int = 1, **details: Any) -> dict[str, Any]:
    return {
        "contract": "meet@1", "op": "propose_meeting", "revision": revision, "interaction_id": "ixn_1", "participants": ["a", "b"],
        "details": {"start": "2027-03-02T15:00:00.000Z", "end": "2027-03-02T16:00:00.000Z", "format": "video", **details},
    }  # fmt: skip


@pytest.fixture
def wb() -> Iterator[tuple[World, Person]]:
    w = World()
    yield w, w.person("Bob")
    w.close()


def test_digest_binds_every_detail() -> None:
    assert digest_proposal(obj()) == digest_proposal(obj())
    assert digest_proposal(obj()) != digest_proposal(obj(format="in_person"))
    assert digest_proposal(obj()) != digest_proposal(obj(revision=2))


def test_text_is_rendered_from_the_signed_object() -> None:
    assert describe_proposal(obj(), "Alice") == "Alice proposes a meeting: 2027-03-02 15:00–16:00 UTC, video (revision r1)"


def test_accepts_the_owners_signature_over_this_digest_only(wb: tuple[World, Person]) -> None:
    w, bob = wb
    c = w.app.consent.request(bob.id, obj(), 24)
    other = digest_proposal(obj(format="in_person"))
    with code("auth"):
        w.app.consent.verify_approval(bob.id, c.id, bob.key.sign(consent_message(other)))
    with code("auth"):
        w.app.consent.verify_approval(bob.id, c.id, w.person("Mallory").key.sign(consent_message(c.digest)))
    approved = w.app.consent.verify_approval(bob.id, c.id, bob.key.sign(consent_message(c.digest)))
    w.app.consent.save(approved)
    assert w.app.consent.is_valid_for(c.id, obj())
    assert not w.app.consent.is_valid_for(c.id, obj(format="either"))
    assert not w.app.consent.is_valid_for("cns_nope", obj())


def test_is_single_use(wb: tuple[World, Person]) -> None:
    w, bob = wb
    c = w.app.consent.request(bob.id, obj(), 24)
    approved = w.app.consent.verify_approval(bob.id, c.id, bob.key.sign(consent_message(c.digest)))
    w.app.consent.mark_used(approved)
    with code("conflict"):
        w.app.consent.verify_approval(bob.id, c.id, bob.key.sign(consent_message(c.digest)))
    assert not w.app.consent.is_valid_for(c.id, obj())


def test_expires(wb: tuple[World, Person]) -> None:
    w, bob = wb
    c = w.app.consent.request(bob.id, obj(), 1)
    w.clock.advance(2 * HOUR)
    with code("lapsed"):
        w.app.consent.verify_approval(bob.id, c.id, bob.key.sign(consent_message(c.digest)))
    assert w.app.consent.pending_for(bob.id) == []


def test_pending_list_expires_stale_requests(wb: tuple[World, Person]) -> None:
    w, bob = wb
    c = w.app.consent.request(bob.id, obj(), 1)
    w.clock.advance(2 * HOUR)
    assert w.app.consent.pending_for(bob.id) == []
    assert w.app.consent.get(c.id).status == "expired"


def test_cannot_be_approved_or_declined_by_someone_else(wb: tuple[World, Person]) -> None:
    w, bob = wb
    c = w.app.consent.request(bob.id, obj(), 24)
    alice = w.person("Alice")
    with code("not_found"):
        w.app.consent.verify_approval(alice.id, c.id, alice.key.sign(consent_message(c.digest)))
    with code("not_found"):
        w.app.consent.decline(alice.id, c.id)
    w.app.consent.decline(bob.id, c.id)
    with code("invalid_request"):
        w.app.consent.decline(bob.id, c.id)
