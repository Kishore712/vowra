from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from vowra.authority.mandates import (
    ANSWER_RIGHT,
    MandateRequest,
    MandateSpec,
    attenuate_mandate,
    mint_mandate,
    read_mandate,
    verify_mandate,
)
from vowra.crypto.keys import Ed25519KeyPair

owner = Ed25519KeyPair.generate()
PUB = owner.public_key_hex
NOW = datetime(2027, 3, 1, 9, tzinfo=UTC)
LATER = datetime(2027, 3, 31, 9, tzinfo=UTC)
OPS = ["ask_availability", "ask_meeting_format", "propose_meeting", ANSWER_RIGHT]
PIDS = ["pid_a", "pid_b", "pid_c"]


def mint(rights: list[tuple[str, str]] | None = None, counterparties: list[str] | None = None, max_depth: int = 2) -> str:
    return mint_mandate(
        owner,
        MandateSpec(
            "own_1", "agt_1",
            [("meet@1", "ask_availability"), ("meet@1", "propose_meeting")] if rights is None else rights,
            ["*"] if counterparties is None else counterparties, LATER, max_depth,
        ),
    )  # fmt: skip


def req(op: str, pid: str = "pid_a", at: datetime = NOW, agent: str = "agt_1") -> MandateRequest:
    return MandateRequest(agent, "meet@1", op, pid, at)


def never(_: str) -> bool:
    return False


def test_carries_its_claims_in_the_authority_block() -> None:
    c = read_mandate(mint(), PUB)
    assert (c.owner_id, c.agent_id) == ("own_1", "agt_1")
    assert c.rights == [("meet@1", "ask_availability"), ("meet@1", "propose_meeting")]
    assert c.counterparties == ["*"]
    assert c.expires_at == "2027-03-31T09:00:00.000Z"
    assert c.blocks == 1


def test_allows_exactly_the_granted_rights() -> None:
    t = mint()
    assert verify_mandate(t, PUB, req("ask_availability"), never).ok
    assert verify_mandate(t, PUB, req("ask_meeting_format"), never).kind == "not_covered"


def test_limits_counterparties_when_not_star() -> None:
    t = mint(counterparties=["pid_a"])
    assert verify_mandate(t, PUB, req("ask_availability", "pid_a"), never).ok
    assert not verify_mandate(t, PUB, req("ask_availability", "pid_b"), never).ok


def test_invalid_under_another_key_after_expiry_for_another_agent_or_once_revoked() -> None:
    t = mint()
    rid = read_mandate(t, PUB).revocation_ids[0]
    results = [
        verify_mandate(t, Ed25519KeyPair.generate().public_key_hex, req("ask_availability"), never),
        verify_mandate(t, PUB, req("ask_availability", at=datetime(2027, 4, 1, tzinfo=UTC)), never),
        verify_mandate(t, PUB, req("ask_availability", agent="agt_2"), never),
        verify_mandate(t, PUB, req("ask_availability"), lambda i: i == rid),
    ]
    assert [r.kind for r in results] == ["invalid"] * 4


def test_rejects_garbage_tokens_as_invalid() -> None:
    assert verify_mandate("not-a-token", PUB, req("ask_availability"), never).kind == "invalid"


def test_can_be_narrowed_by_ops_counterparties_and_expiry() -> None:
    t = attenuate_mandate(
        mint(), PUB, ops=[("meet@1", "ask_availability")], counterparties=["pid_a"], expires_at=datetime(2027, 3, 2, tzinfo=UTC)
    )
    assert read_mandate(t, PUB).blocks == 2
    assert verify_mandate(t, PUB, req("ask_availability", "pid_a"), never).ok
    assert not verify_mandate(t, PUB, req("propose_meeting", "pid_a"), never).ok
    assert not verify_mandate(t, PUB, req("ask_availability", "pid_b"), never).ok
    assert not verify_mandate(t, PUB, req("ask_availability", "pid_a", datetime(2027, 3, 3, tzinfo=UTC)), never).ok


def test_attenuation_cannot_widen_an_added_right_does_nothing() -> None:
    t = attenuate_mandate(mint(), PUB, ops=[("meet@1", "ask_meeting_format")])
    assert not verify_mandate(t, PUB, req("ask_meeting_format"), never).ok


def test_attenuation_needs_a_restriction() -> None:
    with pytest.raises(ValueError):
        attenuate_mandate(mint(), PUB)


def test_revoking_a_mandate_revokes_every_token_derived_from_it() -> None:
    root = mint()
    child = attenuate_mandate(root, PUB, counterparties=["pid_a"])
    rid = read_mandate(root, PUB).revocation_ids[0]
    assert not verify_mandate(child, PUB, req("ask_availability"), lambda i: i == rid).ok


def test_enforces_the_delegation_depth() -> None:
    child = attenuate_mandate(mint(max_depth=0), PUB, counterparties=["pid_a"])
    assert verify_mandate(child, PUB, req("ask_availability"), never).reason == "delegation deeper than allowed"


@settings(max_examples=40, deadline=None)
@given(
    st.lists(st.sampled_from(OPS), min_size=1, max_size=4, unique=True),
    st.lists(st.sampled_from(OPS), min_size=1, max_size=4, unique=True),
    st.lists(st.sampled_from(PIDS), min_size=1, max_size=3, unique=True),
    st.sampled_from(OPS),
    st.sampled_from(PIDS),
)
def test_s3_an_attenuated_token_never_allows_what_the_original_denies(
    granted: list[str], narrowed: list[str], pids: list[str], op: str, pid: str
) -> None:
    original = mint(rights=[("meet@1", o) for o in granted], counterparties=["pid_a", "pid_b"])
    child = attenuate_mandate(original, PUB, ops=[("meet@1", o) for o in narrowed], counterparties=pids)
    child_ok = verify_mandate(child, PUB, req(op, pid), never).ok
    original_ok = verify_mandate(original, PUB, req(op, pid), never).ok
    assert not child_ok or original_ok


def test_refuses_to_mint_an_empty_mandate() -> None:
    with pytest.raises(ValueError):
        mint(rights=[])
    with pytest.raises(ValueError):
        mint(counterparties=[])


def test_injection_in_claims_is_treated_as_a_literal() -> None:
    # Parameters are bound, never spliced into Datalog text.
    evil = 'own_1"); right("x", "y'
    t = mint_mandate(owner, MandateSpec(evil, "agt_1", [("meet@1", "ask_availability")], ["*"], LATER))
    c = read_mandate(t, PUB)
    assert c.owner_id == evil
    assert c.rights == [("meet@1", "ask_availability")]


def test_authorizer_limits_are_explicit_and_bounded() -> None:
    from vowra.authority.mandates import MAX_FACTS, MAX_ITERATIONS, MAX_TIME, _builder

    limits = _builder("allow if true;").limits()
    assert (limits.max_facts, limits.max_iterations, limits.max_time) == (MAX_FACTS, MAX_ITERATIONS, MAX_TIME)
    # Generous enough for a throttled host, small enough to stay a backstop.
    assert timedelta(milliseconds=50) <= MAX_TIME <= timedelta(seconds=1)
