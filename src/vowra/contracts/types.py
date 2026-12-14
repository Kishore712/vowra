"""Compiled contract types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final, Literal

Primitive = Literal["describe", "ask", "tell", "propose", "act", "watch"]
PRIMITIVES: Final[tuple[Primitive, ...]] = ("describe", "ask", "tell", "propose", "act", "watch")

EffectClass = Literal["none", "disclose", "commit", "execute"]
EFFECT_OF: Final[dict[str, EffectClass]] = {
    "describe": "none",
    "ask": "disclose",
    "tell": "disclose",
    "propose": "commit",
    "act": "execute",
    "watch": "disclose",
}

FulfilPath = Literal["source", "agent", "human"]
MeasureKind = Literal["atoms", "bits"]


@dataclass(frozen=True, slots=True)
class FieldType:
    """A parameter or return type. `type` is one of: integer, enum, boolean,
    release_ref, free_text, slot_list, day_list."""

    type: str
    min: int | None = None
    max: int | None = None
    values: tuple[str | int, ...] | None = None
    from_op: str | None = None
    max_length: int | None = None
    max_items: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        for k in ("min", "max", "from_op", "max_length", "max_items"):
            v = getattr(self, k)
            if v is not None:
                out[k] = v
        if self.values is not None:
            out["values"] = list(self.values)
        return out


@dataclass(frozen=True, slots=True)
class DataClassDef:
    name: str
    measure: MeasureKind
    grid_minutes: int | None = None
    source: str | None = None


@dataclass(frozen=True, slots=True)
class OpDef:
    name: str
    primitive: Primitive
    effect: EffectClass
    description: str
    params: dict[str, FieldType]
    returns: dict[str, FieldType]
    fulfil: tuple[FulfilPath, ...]
    #: Worst-case bits one answer can carry: log2 |Range(op)|; infinity for free text and lists.
    capacity_bits: float
    data_class: str | None = None
    projection: str | None = None
    agent_auto_release_max_bits: float | None = None
    confirm: tuple[str, ...] | None = None
    consent_ttl_hours: float | None = None
    requires_confirmed: str | None = None
    executor: str | None = None
    trigger: Literal["on_confirmed"] | None = None


@dataclass(frozen=True, slots=True)
class NormDef:
    effect: Literal["allow", "deny"]
    data_class: str
    to: Literal["contact", "anyone"]
    when: Literal["relationship_active"] | None = None


@dataclass(frozen=True, slots=True)
class Retention:
    releases_days: int = 30
    decisions_days: int = 365


@dataclass(frozen=True, slots=True)
class CompiledContract:
    id: str
    #: Prefix used for generated tool names: "meet@1" -> "meet".
    tool_prefix: str
    description: str
    data_classes: dict[str, DataClassDef]
    ops: dict[str, OpDef]
    norms: tuple[NormDef, ...]
    retention: Retention = field(default_factory=Retention)
    #: Hash of the canonical source, recorded in every decision.
    digest: str = ""
