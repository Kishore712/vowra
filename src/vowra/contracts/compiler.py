"""Contract compiler: YAML source -> runtime form. It is the CI gate for
contracts: any contract that would weaken a constraint (for example a
free-text field an agent may answer) is rejected, with every problem listed."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, TypeGuard, cast

import yaml

from vowra.contracts.types import (
    EFFECT_OF,
    PRIMITIVES,
    CompiledContract,
    DataClassDef,
    FieldType,
    FulfilPath,
    MeasureKind,
    NormDef,
    OpDef,
    Primitive,
    Retention,
)
from vowra.util.canonical import digest_of

#: Projections the Disclosure Engine implements (deterministic, no model inside).
KNOWN_PROJECTIONS: dict[str, str] = {"free_slots": "slot_list", "busy_days": "day_list"}
#: Effect Executor adapters in this build.
KNOWN_EXECUTORS: frozenset[str] = frozenset({"calendar_write"})

_ID = re.compile(r"^[a-z][a-z0-9_]*@[0-9]+$")
_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_OP_KEYS = (
    "primitive",
    "description",
    "data_class",
    "params",
    "returns",
    "fulfil",
    "projection",
    "agent_auto_release_max_bits",
    "confirm",
    "consent_ttl_hours",
    "requires_confirmed",
    "executor",
    "trigger",
)


class ContractCompileError(Exception):
    def __init__(self, contract: str, problems: list[str]) -> None:
        super().__init__(f"contract {contract} rejected:\n  - " + "\n  - ".join(problems))
        self.contract = contract
        self.problems = problems


def _is_int(v: Any) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> TypeGuard[int | float]:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _only_keys(where: str, obj: dict[str, Any], allowed: tuple[str, ...], problems: list[str]) -> None:
    for k in obj:
        if k not in allowed:
            problems.append(f'{where}: unknown field "{k}"')


def field_capacity_bits(t: FieldType) -> float:
    """log2 |Range| for a field; infinity when the range is unbounded or not countable as bits."""
    if t.type == "enum":
        return math.log2(len(t.values or ()))
    if t.type == "integer":
        assert t.min is not None and t.max is not None
        return math.log2(t.max - t.min + 1)
    if t.type == "boolean":
        return 1.0
    return math.inf


def compile_contract(source: str) -> CompiledContract:
    raw = yaml.safe_load(source)
    if not isinstance(raw, dict):
        raise ContractCompileError("<unknown>", ["document must be a mapping"])
    problems: list[str] = []
    cid = str(raw.get("contract", ""))
    _only_keys("contract", raw, ("contract", "description", "data_classes", "ops", "norms", "retention"), problems)
    if not _ID.match(cid):
        problems.append(f'contract id "{cid}" must look like name@version')
    data_classes = _compile_data_classes(raw.get("data_classes"), problems)
    ops = _compile_ops(raw.get("ops"), data_classes, problems)
    norms = _compile_norms(raw.get("norms"), problems)
    retention = _compile_retention(raw.get("retention"), problems)
    if problems:
        raise ContractCompileError(cid or "<unknown>", problems)
    return CompiledContract(
        id=cid,
        tool_prefix=cid.split("@")[0],
        description=str(raw.get("description", "")),
        data_classes=data_classes,
        ops=ops,
        norms=norms,
        retention=retention,
        digest=digest_of(raw),
    )


def _compile_data_classes(data: Any, problems: list[str]) -> dict[str, DataClassDef]:
    out: dict[str, DataClassDef] = {}
    if data is None:
        return out
    if not isinstance(data, dict):
        problems.append("data_classes must be a mapping")
        return out
    for name, d in data.items():
        if not isinstance(d, dict):
            problems.append(f"data class {name} must be a mapping")
            continue
        _only_keys(f"data class {name}", d, ("measure", "grid_minutes", "source"), problems)
        measure = d.get("measure")
        if measure not in ("atoms", "bits"):
            problems.append(f"data class {name}: measure must be atoms or bits")
            continue
        grid: int | None = None
        if "grid_minutes" in d:
            g = d["grid_minutes"]
            # Cells must tile an hour (<= 60) or a day (whole hours dividing 1440).
            tiles = _is_int(g) and g > 0 and (60 % g == 0 if g <= 60 else g % 60 == 0 and 1440 % g == 0)
            if tiles:
                grid = g
            else:
                problems.append(f"data class {name}: grid_minutes must divide 60 or be whole hours dividing a day")
        if measure == "atoms" and grid is None:
            problems.append(f"data class {name}: atoms measure needs grid_minutes")
        src = d.get("source")
        out[str(name)] = DataClassDef(str(name), cast(MeasureKind, measure), grid, None if src is None else str(src))
    return out


def _compile_param(where: str, d: Any, problems: list[str]) -> FieldType | None:
    if not isinstance(d, dict):
        problems.append(f"{where}: must be a mapping")
        return None
    t = d.get("type")
    if t == "integer":
        _only_keys(where, d, ("type", "min", "max"), problems)
        lo, hi = d.get("min"), d.get("max")
        if not (_is_int(lo) and _is_int(hi) and lo <= hi):
            problems.append(f"{where}: integer needs integer min <= max")
            return None
        return FieldType("integer", min=lo, max=hi)
    if t == "enum":
        _only_keys(where, d, ("type", "values"), problems)
        values = d.get("values")
        if not isinstance(values, list) or not values or len(set(map(repr, values))) != len(values):
            problems.append(f"{where}: enum needs a non-empty list of distinct values")
            return None
        if not all(isinstance(v, str) or _is_int(v) for v in values):
            problems.append(f"{where}: enum values must be strings or integers")
            return None
        return FieldType("enum", values=tuple(values))
    if t == "boolean":
        _only_keys(where, d, ("type",), problems)
        return FieldType("boolean")
    if t == "release_ref":
        _only_keys(where, d, ("type", "from_op"), problems)
        if not isinstance(d.get("from_op"), str):
            problems.append(f"{where}: release_ref needs from_op")
            return None
        return FieldType("release_ref", from_op=d["from_op"])
    if t == "free_text":
        _only_keys(where, d, ("type", "max_length"), problems)
        m = d.get("max_length")
        if not (_is_int(m) and 0 < m <= 2000):
            problems.append(f"{where}: free_text needs max_length between 1 and 2000")
            return None
        return FieldType("free_text", max_length=m)
    problems.append(f'{where}: unknown type "{t}"')
    return None


def _compile_return(where: str, d: Any, problems: list[str]) -> FieldType | None:
    if isinstance(d, dict) and d.get("type") in ("slot_list", "day_list"):
        _only_keys(where, d, ("type", "max_items"), problems)
        m = d.get("max_items")
        if not (_is_int(m) and 1 <= m <= 14):
            problems.append(f"{where}: {d['type']} needs max_items between 1 and 14")
            return None
        return FieldType(str(d["type"]), max_items=m)
    p = _compile_param(where, d, problems)
    if p is not None and p.type == "release_ref":
        problems.append(f"{where}: release_ref is not a return type")
        return None
    return p


def _has_free_text(fields: dict[str, FieldType]) -> bool:
    return any(f.type == "free_text" for f in fields.values())


def _compile_ops(data: Any, data_classes: dict[str, DataClassDef], problems: list[str]) -> dict[str, OpDef]:
    out: dict[str, OpDef] = {}
    if not isinstance(data, dict):
        problems.append("ops must be a mapping")
        return out
    for name, d in data.items():
        where = f"op {name}"
        if not _NAME.match(str(name)):
            problems.append(f"{where}: name must be snake_case")
        if not isinstance(d, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        _only_keys(where, d, _OP_KEYS, problems)
        primitive = d.get("primitive")
        if primitive not in PRIMITIVES:
            problems.append(f'{where}: unknown primitive "{primitive}"')
            continue
        if primitive == "describe":
            problems.append(f"{where}: describe is built in and cannot be declared")
            continue
        params: dict[str, FieldType] = {}
        if "params" in d:
            if not isinstance(d["params"], dict):
                problems.append(f"{where}: params must be a mapping")
            else:
                for p, pd in d["params"].items():
                    c = _compile_param(f"{where} param {p}", pd, problems)
                    if c:
                        params[str(p)] = c
        returns: dict[str, FieldType] = {}
        if "returns" in d:
            if not isinstance(d["returns"], dict):
                problems.append(f"{where}: returns must be a mapping")
            else:
                for r, rd in d["returns"].items():
                    c = _compile_return(f"{where} return {r}", rd, problems)
                    if c:
                        returns[str(r)] = c
        fulfil = d.get("fulfil", [])
        if not isinstance(fulfil, list):
            problems.append(f"{where}: fulfil must be a list")
            fulfil = []
        trigger = d.get("trigger")
        if trigger is not None and trigger != "on_confirmed":
            problems.append(f"{where}: unknown trigger")
            trigger = None
        confirm = d.get("confirm")
        aar = d.get("agent_auto_release_max_bits")
        ttl = d.get("consent_ttl_hours")
        out[str(name)] = OpDef(
            name=str(name),
            primitive=cast(Primitive, primitive),
            effect=EFFECT_OF[primitive],
            description=str(d.get("description", "")),
            params=params,
            returns=returns,
            fulfil=tuple(cast(list[FulfilPath], fulfil)),
            capacity_bits=sum((field_capacity_bits(r) for r in returns.values()), 0.0),
            data_class=d["data_class"] if isinstance(d.get("data_class"), str) else None,
            projection=d["projection"] if isinstance(d.get("projection"), str) else None,
            agent_auto_release_max_bits=float(aar) if _is_num(aar) else None,
            confirm=tuple(str(c) for c in confirm) if isinstance(confirm, list) else None,
            consent_ttl_hours=float(ttl) if _is_num(ttl) else None,
            requires_confirmed=d["requires_confirmed"] if isinstance(d.get("requires_confirmed"), str) else None,
            executor=d["executor"] if isinstance(d.get("executor"), str) else None,
            trigger="on_confirmed" if trigger == "on_confirmed" else None,
        )
    for op in out.values():
        _check_op(op, out, data_classes, problems)
    return out


def _check_op(op: OpDef, ops: dict[str, OpDef], data_classes: dict[str, DataClassDef], problems: list[str]) -> None:
    where = f"op {op.name}"
    valid_paths = ("source", "agent", "human")
    if len(set(op.fulfil)) != len(op.fulfil) or not all(p in valid_paths for p in op.fulfil):
        problems.append(f"{where}: fulfil must list distinct paths from source, agent, human")
    needs_dc = op.primitive in ("ask", "watch", "tell")
    dc = data_classes.get(op.data_class) if op.data_class else None
    if needs_dc and dc is None:
        problems.append(f"{where}: {op.primitive} needs a declared data_class")
    if not needs_dc and op.data_class:
        problems.append(f"{where}: {op.primitive} does not take a data_class")

    if op.primitive in ("ask", "watch"):
        if not op.returns:
            problems.append(f"{where}: {op.primitive} needs returns")
        if not op.fulfil:
            problems.append(f"{where}: {op.primitive} needs a fulfil list")
        if op.primitive == "watch" and op.fulfil != ("source",):
            problems.append(f"{where}: watch can only be fulfilled from a source")
        if "source" in op.fulfil:
            if dc is None or not dc.source:
                problems.append(f"{where}: source path needs data_class with a source")
            proj = KNOWN_PROJECTIONS.get(op.projection or "")
            if proj is None:
                problems.append(f"{where}: source path needs a known projection")
            elif not any(r.type == proj for r in op.returns.values()):
                problems.append(f"{where}: projection {op.projection} returns {proj}")
        if "agent" in op.fulfil:
            # P2: the agent path is bounded by channel capacity, so every
            # field an agent writes must have a finite, countable range.
            if not math.isfinite(op.capacity_bits):
                problems.append(f"{where}: agent path needs finite response range (no free text or lists)")
            if op.agent_auto_release_max_bits is None:
                problems.append(f"{where}: agent path needs agent_auto_release_max_bits")
        if _has_free_text(op.returns) and op.fulfil != ("human",):
            problems.append(f"{where}: free_text is only allowed with fulfil [human]")
        if dc is not None and dc.measure == "bits" and not math.isfinite(op.capacity_bits) and any(p != "human" for p in op.fulfil):
            problems.append(f"{where}: bits measure needs a finite range")
        if dc is not None and dc.measure == "atoms" and not any(r.type in ("slot_list", "day_list") for r in op.returns.values()):
            problems.append(f"{where}: atoms measure needs a slot_list or day_list return")
    elif op.fulfil:
        problems.append(f"{where}: only ask and watch take a fulfil list")

    if op.primitive == "tell":
        if not op.params:
            problems.append(f"{where}: tell needs params (the payload)")
        if _has_free_text(op.params):
            problems.append(f"{where}: free_text tell needs human review, not supported in v0.1")
    if op.primitive == "propose":
        if not op.confirm or not all(c in ("requester", "responder") for c in op.confirm):
            problems.append(f"{where}: propose needs confirm from requester and/or responder")
        if _has_free_text(op.params):
            problems.append(f"{where}: free_text in a commitment is not allowed")
    for pname, p in op.params.items():
        if p.type == "release_ref":
            src = ops.get(p.from_op or "")
            if src is None or src.primitive != "ask" or not any(r.type == "slot_list" for r in src.returns.values()):
                problems.append(f"{where} param {pname}: release_ref must point at an ask op returning slot_list")
        if p.type == "free_text" and op.primitive != "ask":
            problems.append(f"{where} param {pname}: free_text not allowed")
    if op.primitive == "act":
        if op.executor not in KNOWN_EXECUTORS:
            problems.append(f"{where}: act needs a known executor")
        if op.requires_confirmed and (ops.get(op.requires_confirmed) is None or ops[op.requires_confirmed].primitive != "propose"):
            problems.append(f"{where}: requires_confirmed must name a propose op")
        if op.trigger == "on_confirmed" and not op.requires_confirmed:
            problems.append(f"{where}: on_confirmed trigger needs requires_confirmed")
    elif op.executor or op.requires_confirmed or op.trigger:
        problems.append(f"{where}: executor, requires_confirmed and trigger apply only to act")


def _compile_norms(data: Any, problems: list[str]) -> tuple[NormDef, ...]:
    if data is None:
        return ()
    if not isinstance(data, list):
        problems.append("norms must be a list")
        return ()
    out: list[NormDef] = []
    for i, n in enumerate(data):
        where = f"norm {i}"
        if not isinstance(n, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        _only_keys(where, n, ("effect", "data_class", "to", "when"), problems)
        ok = True
        if n.get("effect") not in ("allow", "deny"):
            problems.append(f"{where}: effect must be allow or deny")
            ok = False
        if not isinstance(n.get("data_class"), str) or not _NAME.match(n["data_class"]):
            problems.append(f"{where}: data_class required")
            ok = False
        if n.get("to") not in ("contact", "anyone"):
            problems.append(f"{where}: to must be contact or anyone")
            ok = False
        if n.get("when") not in (None, "relationship_active"):
            problems.append(f"{where}: unknown condition")
            ok = False
        if ok:
            out.append(NormDef(n["effect"], n["data_class"], n["to"], n.get("when")))
    return tuple(out)


def _compile_retention(data: Any, problems: list[str]) -> Retention:
    if data is None:
        return Retention()
    if not isinstance(data, dict):
        problems.append("retention must be a mapping")
        return Retention()
    _only_keys("retention", data, ("releases_days", "decisions_days"), problems)
    r, d = data.get("releases_days", 30), data.get("decisions_days", 365)
    return Retention(r if _is_int(r) else 30, d if _is_int(d) else 365)


def load_contract_file(path: str | Path) -> CompiledContract:
    return compile_contract(Path(path).read_text(encoding="utf-8"))


def load_contracts_dir(directory: str | Path) -> list[CompiledContract]:
    files = sorted(p for p in Path(directory).iterdir() if p.suffix in (".yaml", ".yml"))
    return [load_contract_file(p) for p in files]
