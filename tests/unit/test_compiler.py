import math
import re

import pytest

from tests.helpers import CONTRACTS_DIR
from vowra.contracts.compiler import ContractCompileError, compile_contract, field_capacity_bits, load_contracts_dir
from vowra.contracts.types import FieldType

MEET = (CONTRACTS_DIR / "meet@1.yaml").read_text()


def with_op(op: str) -> str:
    return f"""contract: t@1
description: test
data_classes:
  avail: {{ measure: atoms, grid_minutes: 30, source: freebusy }}
  fmt: {{ measure: bits }}
ops:
  ask_avail:
    primitive: ask
    data_class: avail
    returns: {{ slots: {{ type: slot_list, max_items: 3 }} }}
    fulfil: [source]
    projection: free_slots
{op}
"""


def problems(src: str) -> list[str]:
    try:
        compile_contract(src)
    except ContractCompileError as e:
        return e.problems
    return []


def test_compiles_meet_with_expected_ops_effects_and_capacities() -> None:
    c = compile_contract(MEET)
    assert c.id == "meet@1"
    assert c.tool_prefix == "meet"
    assert list(c.ops) == ["ask_availability", "ask_meeting_format", "propose_meeting", "create_calendar_event"]
    assert c.ops["ask_availability"].effect == "disclose"
    assert c.ops["propose_meeting"].effect == "commit"
    assert c.ops["create_calendar_event"].effect == "execute"
    assert math.isclose(c.ops["ask_meeting_format"].capacity_bits, math.log2(3))
    assert c.ops["ask_availability"].capacity_bits == math.inf
    assert re.fullmatch(r"[a-f0-9]{64}", c.digest)


def test_digest_is_stable_and_changes_with_any_edit() -> None:
    assert compile_contract(MEET).digest == compile_contract(MEET).digest
    assert compile_contract(MEET).digest != compile_contract(MEET.replace("max_items: 3", "max_items: 2")).digest


def test_loads_every_contract_in_the_directory() -> None:
    assert any(c.id == "meet@1" for c in load_contracts_dir(CONTRACTS_DIR))


def test_field_capacity_is_log2_of_range_size() -> None:
    assert field_capacity_bits(FieldType("boolean")) == 1
    assert field_capacity_bits(FieldType("enum", values=("a", "b", "c", "d"))) == 2
    assert field_capacity_bits(FieldType("integer", min=1, max=8)) == 3
    assert field_capacity_bits(FieldType("free_text", max_length=10)) == math.inf


CASES = [
    ("unknown keys", "  bad_op:\n    primitive: ask\n    surprise: 1", r"unknown field"),
    ("agent path with free text",
     "  ask_note:\n    primitive: ask\n    data_class: fmt\n    returns: { note: { type: free_text, max_length: 100 } }\n"
     "    fulfil: [agent]\n    agent_auto_release_max_bits: 2", r"finite response range|free_text"),
    ("agent path without auto-release limit",
     "  ask_fmt:\n    primitive: ask\n    data_class: fmt\n    returns: { f: { type: boolean } }\n    fulfil: [agent]",
     r"agent_auto_release_max_bits"),
    ("watch not from a source",
     "  watch_fmt:\n    primitive: watch\n    data_class: fmt\n    returns: { f: { type: boolean } }\n    fulfil: [agent]\n"
     "    agent_auto_release_max_bits: 1", r"watch can only be fulfilled from a source"),
    ("propose without confirm", "  propose_x:\n    primitive: propose\n    params: { slot: { type: release_ref, from_op: ask_avail } }", r"confirm"),
    ("release_ref to a non-ask op",
     "  propose_x:\n    primitive: propose\n    params: { slot: { type: release_ref, from_op: nothing } }\n    confirm: [requester, responder]",
     r"release_ref|from_op"),
    ("act with unknown executor",
     "  propose_x:\n    primitive: propose\n    params: { slot: { type: release_ref, from_op: ask_avail } }\n"
     "    confirm: [requester, responder]\n  act_x:\n    primitive: act\n    requires_confirmed: propose_x\n    executor: rm_rf",
     r"executor"),
    ("declared describe", "  describe_me:\n    primitive: describe", r"describe is built in"),
    ("unknown primitive", "  foo:\n    primitive: delete", r"unknown primitive"),
    ("source path with an unknown projection",
     "  ask_more:\n    primitive: ask\n    data_class: avail\n    returns: { slots: { type: slot_list, max_items: 3 } }\n"
     "    fulfil: [source]\n    projection: read_everything", r"known projection"),
    ("ask without a data class", "  ask_none:\n    primitive: ask\n    returns: { f: { type: boolean } }\n    fulfil: [human]", r"data_class"),
    ("free text in a commitment",
     "  propose_x:\n    primitive: propose\n    params: { note: { type: free_text, max_length: 10 } }\n    confirm: [responder]",
     r"free_text"),
    ("free text tell", "  tell_x:\n    primitive: tell\n    data_class: fmt\n    params: { note: { type: free_text, max_length: 10 } }", r"free_text"),
    ("enum with duplicates",
     "  ask_d:\n    primitive: ask\n    data_class: fmt\n    returns: { f: { type: enum, values: [a, a] } }\n    fulfil: [human]", r"distinct"),
    ("slot list too long",
     "  ask_l:\n    primitive: ask\n    data_class: avail\n    returns: { s: { type: slot_list, max_items: 99 } }\n    fulfil: [source]\n"
     "    projection: free_slots", r"max_items"),
    ("on_confirmed without requires_confirmed",
     "  act_x:\n    primitive: act\n    executor: calendar_write\n    trigger: on_confirmed", r"on_confirmed"),
    ("a fulfil list on propose",
     "  propose_x:\n    primitive: propose\n    params: { slot: { type: release_ref, from_op: ask_avail } }\n"
     "    confirm: [responder]\n    fulfil: [human]", r"only ask and watch"),
]  # fmt: skip


@pytest.mark.parametrize(("name", "op", "pattern"), CASES, ids=[c[0] for c in CASES])
def test_rejects_unsafe_contracts(name: str, op: str, pattern: str) -> None:
    p = problems(with_op(op))
    assert any(re.search(pattern, x) for x in p), p


def test_rejects_bad_grids_and_non_mapping_documents() -> None:
    assert any(
        "grid_minutes" in p
        for p in problems("contract: t@1\ndescription: d\ndata_classes:\n  a: { measure: atoms, grid_minutes: 7 }\nops: {}")
    )
    with pytest.raises(ContractCompileError):
        compile_contract("- just\n- a list")
    assert any("name@version" in p for p in problems("contract: Bad\nops: {}"))


def test_accepts_whole_hour_grids_that_divide_a_day() -> None:
    src = with_op("").replace("grid_minutes: 30", "grid_minutes: 1440")
    assert compile_contract(src).data_classes["avail"].grid_minutes == 1440


def test_reports_every_problem_at_once() -> None:
    assert len(problems(with_op("  foo:\n    primitive: delete\n  bar:\n    primitive: describe"))) >= 2
