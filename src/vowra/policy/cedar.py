"""Policy compilation and evaluation with Cedar.

The schema gives the decision context exactly three typed attributes. There
is no attribute for anything a peer wrote, so Cedar's validator rejects any
policy that tries to read peer content: S7 is a property of the schema, not a
coding convention."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import cedarpy

from vowra.authority.grants import qualified
from vowra.contracts.types import CompiledContract
from vowra.model import Grant, OwnerNorm

NS = "Vowra"

#: Ordered (policy id, Cedar text). Cedar names policies policy0, policy1… by
#: position; the ids here are what decision reasons report.
PolicySet = list[tuple[str, str]]


@dataclass(frozen=True)
class CedarContext:
    relationship_active: bool
    #: Contract-qualified data class this op discloses, or "" if none.
    data_class: str
    recipient_is_contact: bool


@dataclass(frozen=True)
class CedarResult:
    allowed: bool
    reasons: list[str]
    errors: list[str]


class PolicyValidationError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("policy set failed validation: " + "; ".join(errors))
        self.errors = errors


def _lit(s: str) -> str:
    return json.dumps(s)


def _action_id(contract: str, op: str) -> str:
    return f"{contract}:{op}"


class PolicyEngine:
    def __init__(self, contracts: dict[str, CompiledContract]) -> None:
        self.contracts = contracts
        self.schema = _build_schema(contracts.values())
        self._contract_norms: PolicySet = [p for c in contracts.values() for p in _contract_norm_policies(c)]
        self.validate(self._contract_norms)

    def validate(self, policies: PolicySet | str) -> None:
        """Strict validation against the schema. Raises PolicyValidationError."""
        text = policies if isinstance(policies, str) else _text(policies)
        if not text.strip():
            return
        result = cedarpy.validate_policies(text, self.schema)
        if not result.validation_passed:
            raise PolicyValidationError([str(e) for e in result.errors])

    def policy_set_for(self, grants: Iterable[Grant], owner_norms: Iterable[OwnerNorm]) -> PolicySet:
        """The policy set that governs disclosures by one grantor."""
        out = list(self._contract_norms)
        out += [(f"grant:{g.id}:v{g.version}", _grant_policy(g)) for g in grants]
        out += [(f"owner-norm:{n.id}", _owner_norm_policy(n)) for n in owner_norms]
        return out

    def authorize(self, principal: str, contract: str, op: str, resource: str, context: CedarContext, policies: PolicySet) -> CedarResult:
        c = self.contracts.get(contract)
        if c is None or op not in c.ops:
            return CedarResult(False, [], ["unknown op"])
        request: dict[str, Any] = {
            "principal": f"{NS}::Owner::{_lit(principal)}",
            "action": f"{NS}::Action::{_lit(_action_id(contract, op))}",
            "resource": f"{NS}::Owner::{_lit(resource)}",
            "context": {
                "relationship_active": context.relationship_active,
                "data_class": context.data_class,
                "recipient_is_contact": context.recipient_is_contact,
            },
        }
        r = cedarpy.is_authorized(request, _text(policies), [], schema=self.schema)
        names = [pid for pid, _ in policies]

        def name(p: str) -> str:
            idx = int(p.removeprefix("policy")) if p.startswith("policy") and p[6:].isdigit() else -1
            return names[idx] if 0 <= idx < len(names) else p

        return CedarResult(bool(r.allowed), [name(p) for p in r.diagnostics.reasons], [str(e) for e in r.diagnostics.errors])


def _text(policies: PolicySet) -> str:
    return "\n".join(text for _, text in policies)


def _build_schema(contracts: Iterable[CompiledContract]) -> str:
    lines = [
        f"namespace {NS} {{",
        "  entity Owner;",
        "  type DecisionContext = { relationship_active: Bool, data_class: String, recipient_is_contact: Bool };",
    ]
    for c in contracts:
        for op in c.ops:
            lines.append(
                f"  action {_lit(_action_id(c.id, op))} appliesTo {{ principal: Owner, resource: Owner, context: DecisionContext }};"
            )
    lines.append("}")
    return "\n".join(lines)


def _grant_policy(g: Grant) -> str:
    actions = ", ".join(f"{NS}::Action::{_lit(_action_id(g.contract, op))}" for op in g.ops)
    return f"permit (principal == {NS}::Owner::{_lit(g.grantee_id)}, action in [{actions}], resource == {NS}::Owner::{_lit(g.grantor_id)});"


def _owner_norm_policy(n: OwnerNorm) -> str:
    # Only the discloser's own norms are put in the set for a decision, so the
    # rule needs no resource constraint (it also covers tell, where the
    # resource is the recipient).
    return f"forbid (principal, action, resource) when {{ context.data_class == {_lit(n.data_class)} }};"


def _contract_norm_policies(c: CompiledContract) -> PolicySet:
    """Contract norms (P1). Allow norms are *required*: a data class may flow
    only when one of its allow norms holds, so each class gets a forbid-unless
    rule. A class with no allow norm never flows. Deny norms always win."""
    out: PolicySet = []
    classes = list(dict.fromkeys([*c.data_classes, *(n.data_class for n in c.norms)]))
    for dc in classes:
        key = qualified(c.id, dc)
        conds = []
        for n in (n for n in c.norms if n.effect == "allow" and n.data_class == dc):
            parts = []
            if n.when == "relationship_active":
                parts.append("context.relationship_active")
            if n.to == "contact":
                parts.append("context.recipient_is_contact")
            conds.append(f"({' && '.join(parts)})" if parts else "true")
        when = f"when {{ context.data_class == {_lit(key)} }}"
        text = (
            f"forbid (principal, action, resource) {when} unless {{ {' || '.join(conds)} }};"
            if conds
            else f"forbid (principal, action, resource) {when};"
        )
        out.append((f"norm:{key}:required", text))
        for i, n in enumerate(n for n in c.norms if n.effect == "deny" and n.data_class == dc):
            cond = f"context.data_class == {_lit(key)}" + (" && context.recipient_is_contact" if n.to == "contact" else "")
            out.append((f"norm:{key}:deny:{i}", f"forbid (principal, action, resource) when {{ {cond} }};"))
    return out
