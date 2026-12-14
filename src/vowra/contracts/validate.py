"""Schema validation of parameters and answers. Unknown fields are rejected,
not ignored, so nothing can be smuggled through an extra field (P2)."""

from __future__ import annotations

import re
from typing import Any

from vowra.contracts.types import FieldType, OpDef
from vowra.util.clock import iso, parse_time
from vowra.util.errors import VowraError, invalid

TypedValue = str | int | bool | list[dict[str, str]] | list[str]
TypedRecord = dict[str, Any]

RELEASE_REF = re.compile(r"^rel_[a-f0-9]{32}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _check(where: str, t: FieldType, v: Any) -> Any:
    if t.type == "integer":
        if not (isinstance(v, int) and not isinstance(v, bool)) or not (t.min is not None and t.max is not None and t.min <= v <= t.max):
            raise invalid(f"{where} must be an integer between {t.min} and {t.max}")
        return v
    if t.type == "enum":
        values = t.values or ()
        # bool is an int in Python: never let True stand in for 1.
        if isinstance(v, bool) or not any(type(v) is type(x) and v == x for x in values):
            raise invalid(f"{where} must be one of {', '.join(map(str, values))}")
        return v
    if t.type == "boolean":
        if not isinstance(v, bool):
            raise invalid(f"{where} must be a boolean")
        return v
    if t.type == "release_ref":
        if not isinstance(v, str) or not RELEASE_REF.match(v):
            raise invalid(f"{where} must be a release reference")
        return v
    if t.type == "free_text":
        if not isinstance(v, str) or len(v) > (t.max_length or 0):
            raise invalid(f"{where} must be text up to {t.max_length} characters")
        return v
    if t.type == "slot_list":
        if not isinstance(v, list) or len(v) > (t.max_items or 0):
            raise invalid(f"{where} must be a list of at most {t.max_items} slots")
        return [_check_slot(f"{where}[{i}]", s) for i, s in enumerate(v)]
    if t.type == "day_list":
        if not isinstance(v, list) or len(v) > (t.max_items or 0) or not all(isinstance(d, str) and _DATE.match(d) for d in v):
            raise invalid(f"{where} must be a list of at most {t.max_items} dates")
        return list(v)
    raise VowraError("internal", f"unknown field type {t.type}")


def _check_slot(where: str, s: Any) -> dict[str, str]:
    if not isinstance(s, dict):
        raise invalid(f"{where} must be a slot")
    if set(s) - {"ref", "start", "end"}:
        raise invalid(f"{where} has unknown fields")
    ref, start, end = s.get("ref"), s.get("start"), s.get("end")
    if not isinstance(ref, str) or not RELEASE_REF.match(ref):
        raise invalid(f"{where}.ref malformed")
    try:
        if not isinstance(start, str) or not isinstance(end, str):
            raise ValueError
        s0, e0 = parse_time(start), parse_time(end)
    except ValueError:
        raise invalid(f"{where} times must be ISO-8601 UTC") from None
    if iso(s0) != start or iso(e0) != end:
        raise invalid(f"{where} times must be ISO-8601 UTC")
    if e0 <= s0:
        raise invalid(f"{where} must end after it starts")
    return {"ref": ref, "start": start, "end": end}


def _validate(kind: str, schema: dict[str, FieldType], value: Any, op: str) -> TypedRecord:
    if not isinstance(value, dict):
        raise invalid(f"{kind} must be an object")
    for key in value:
        if key not in schema:
            raise invalid(f'unknown {kind} field "{key}" for {op}')
    out: TypedRecord = {}
    for name, t in schema.items():
        if name not in value:
            raise invalid(f'missing {kind} field "{name}" for {op}')
        out[name] = _check(f"{kind} {name}", t, value[name])
    return out


def validate_params(op: OpDef, params: Any) -> TypedRecord:
    return _validate("param", op.params, {} if params is None else params, op.name)


def validate_returns(op: OpDef, value: Any) -> TypedRecord:
    """Validates an answer against Range(op). Used for agent and human answers (P2)."""
    return _validate("answer", op.returns, value, op.name)
