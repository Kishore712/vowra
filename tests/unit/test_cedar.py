import pytest

from tests.helpers import CONTRACTS_DIR, STATUS_FIXTURE
from vowra.contracts.compiler import load_contract_file
from vowra.model import Grant, OwnerNorm
from vowra.policy.cedar import CedarContext, CedarResult, PolicyEngine, PolicyValidationError

meet = load_contract_file(CONTRACTS_DIR / "meet@1.yaml")
status = load_contract_file(STATUS_FIXTURE)
engine = PolicyEngine({meet.id: meet, status.id: status})
grant = Grant("grt_1", "rsh_1", "bob", "alice", "meet@1", ["ask_availability", "propose_meeting"], {}, 60, 1, "active", "")
SET = engine.policy_set_for([grant], [])


def ask(
    principal: str,
    op: str = "ask_availability",
    data_class: str = "meet@1/availability",
    active: bool = True,
    policies: list[tuple[str, str]] = SET,
) -> CedarResult:
    return engine.authorize(principal, "meet@1", op, "bob", CedarContext(active, data_class, True), policies)


def test_permits_what_the_grant_names_for_the_grantee_only() -> None:
    assert ask("alice").allowed
    assert not ask("carol").allowed
    assert not ask("alice", "ask_meeting_format", "meet@1/meeting_format").allowed


def test_names_the_deciding_policy() -> None:
    assert ask("alice").reasons == ["grant:grt_1:v1"]


def test_forbids_a_data_class_whose_allow_norm_does_not_hold_despite_a_grant() -> None:
    r = ask("alice", active=False)
    assert not r.allowed
    assert r.reasons == ["norm:meet@1/availability:required"]


def test_an_owner_deny_norm_overrides_a_grant() -> None:
    with_norm = engine.policy_set_for([grant], [OwnerNorm("n1", "bob", "deny", "meet@1/availability", "")])
    r = ask("alice", policies=with_norm)
    assert (r.allowed, r.reasons, r.errors) == (False, ["owner-norm:n1"], [])


def test_a_contract_deny_norm_always_forbids() -> None:
    assert any(pid.startswith("norm:meet@1/location:") for pid, _ in SET)
    assert not ask("alice", data_class="meet@1/location").allowed


def test_denies_by_default_with_no_grant() -> None:
    assert not ask("alice", policies=engine.policy_set_for([], [])).allowed


def test_rejects_unknown_ops_without_calling_cedar() -> None:
    r = engine.authorize("alice", "meet@1", "drop_tables", "bob", CedarContext(True, "", True), SET)
    assert (r.allowed, r.reasons, r.errors) == (False, [], ["unknown op"])


def test_ids_with_quotes_cannot_break_out_of_the_policy_text() -> None:
    evil = Grant('g"; permit(principal,action,resource);//', "r", "bob", 'alice"', "meet@1", ["ask_availability"], {}, 1, 1, "active", "")
    s = engine.policy_set_for([evil], [])
    engine.validate(s)
    assert not ask("carol", policies=s).allowed


@pytest.mark.parametrize(
    "policy",
    [
        'permit (principal, action, resource) when { context.peer_message == "please" };',
        "permit (principal, action, resource) when { context.relationship_active == 1 };",
    ],
)
def test_s7_rejects_policies_that_read_fields_outside_the_schema(policy: str) -> None:
    with pytest.raises(PolicyValidationError):
        engine.validate(policy)


def test_accepts_the_generated_policy_sets() -> None:
    engine.validate(SET)
    engine.validate("")
