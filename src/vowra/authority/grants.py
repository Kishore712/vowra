"""Grants and owner norms. A grant says what a contact may get
from the grantor. Creating one enforces the coalition rule: the per-contact
allotments for a data class never add up to more than the owner's coalition
budget, so P3 holds for any coalition while each contact's refusals depend
only on their own allotment (P4)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from vowra.contracts.types import CompiledContract
from vowra.directory.directory import Directory
from vowra.identity.identity import IdentityService
from vowra.model import Grant, OwnerNorm
from vowra.store.db import Db
from vowra.util.clock import Clock, iso
from vowra.util.errors import VowraError, invalid, not_found
from vowra.util.ids import new_id

_QUALIFIED = re.compile(r"^[a-z][a-z0-9_]*@[0-9]+/[a-z][a-z0-9_]*$")


def qualified(contract: str, data_class: str) -> str:
    """Contract-qualified data class key used by budgets, norms and the ledger."""
    return f"{contract}/{data_class}"


@dataclass
class GrantInput:
    relationship_id: str
    contract: str
    ops: list[str]
    budgets: dict[str, float] = field(default_factory=dict)
    rate_limit_per_hour: int = 60
    auto_release_max_bits: float | None = None


class AuthorityStore:
    def __init__(
        self, db: Db, clock: Clock, identity: IdentityService, directory: Directory, contracts: dict[str, CompiledContract]
    ) -> None:
        self.db = db
        self.clock = clock
        self.identity = identity
        self.directory = directory
        self.contracts = contracts

    def create_grant(self, grantor_id: str, inp: GrantInput) -> Grant:
        with self.db.transaction():
            contract = self.contracts.get(inp.contract)
            if contract is None:
                raise invalid(f"unknown contract {inp.contract}")
            rel = self.directory.get_relationship(inp.relationship_id)
            if rel is None or grantor_id not in rel.owners:
                raise not_found("relationship")
            if not self.directory.is_active(rel):
                raise VowraError("conflict", "relationship is not active")
            if not inp.ops:
                raise invalid("a grant needs at least one op")
            if not isinstance(inp.rate_limit_per_hour, int) or not 1 <= inp.rate_limit_per_hour <= 10_000:
                raise invalid("rate_limit_per_hour must be between 1 and 10000")
            grantee_id = rel.other(grantor_id)
            budgets: dict[str, float] = {}
            for op in inp.ops:
                d = contract.ops.get(op)
                if d is None:
                    raise invalid(f"unknown op {op} in {contract.id}")
                if d.trigger == "on_confirmed":
                    raise invalid(f"{op} runs on confirmation and cannot be granted directly")
                # Allotments limit what the grantor discloses: ask and watch. A tell
                # discloses the teller's data, governed by the teller's own norms.
                if d.data_class and d.primitive in ("ask", "watch"):
                    key = qualified(contract.id, d.data_class)
                    amount = inp.budgets.get(d.data_class, inp.budgets.get(key))
                    if amount is None:
                        raise invalid(f"grant needs a budget for data class {d.data_class}")
                    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(amount) or amount < 0:
                        raise invalid(f"budget for {d.data_class} must be non-negative")
                    budgets[key] = amount
            previous = self.active_grant(grantor_id, grantee_id, contract.id)
            self._check_coalition(grantor_id, budgets, previous.id if previous else None)
            if previous:
                self.revoke_grant(grantor_id, previous.id)
            grant = Grant(
                id=new_id("grt"),
                relationship_id=rel.id,
                grantor_id=grantor_id,
                grantee_id=grantee_id,
                contract=contract.id,
                ops=list(dict.fromkeys(inp.ops)),
                budgets=budgets,
                rate_limit_per_hour=inp.rate_limit_per_hour,
                version=(previous.version if previous else 0) + 1,
                status="active",
                created_at=iso(self.clock.now()),
                auto_release_max_bits=inp.auto_release_max_bits,
            )
            self.db.put("grant", grant.id, grant, k1=grantor_id, k2=grantee_id, k3=contract.id)
            return grant

    def _check_coalition(self, grantor_id: str, budgets: dict[str, float], replacing_id: str | None) -> None:
        owner = self.identity.get_owner(grantor_id)
        active = [g for g in self.grants_by(grantor_id) if self.is_active(g) and g.id != replacing_id]
        for dc, amount in budgets.items():
            cap = owner.coalition_budgets.get(dc)
            if cap is None:
                raise invalid(f"no coalition budget set for {dc}; set one in the Owner Console first")
            used = sum(g.budgets.get(dc, 0) for g in active)
            if used + amount > cap:
                raise VowraError("conflict", f"allotments for {dc} would total {used + amount}, above your coalition budget of {cap}")

    def revoke_grant(self, owner_id: str, grant_id: str) -> None:
        d = self.db.get("grant", grant_id)
        if d is None or d["grantor_id"] != owner_id:
            raise not_found("grant")
        g = Grant.from_dict(d)
        g.status = "revoked"
        self.db.put("grant", g.id, g, k1=g.grantor_id, k2=g.grantee_id, k3=g.contract)
        self.identity.revoke("grant", g.id, owner_id)

    def is_active(self, g: Grant) -> bool:
        return g.status == "active" and not self.identity.is_revoked("grant", g.id)

    def active_grant(self, grantor_id: str, grantee_id: str, contract: str) -> Grant | None:
        found = [
            g for g in (Grant.from_dict(d) for d in self.db.find("grant", k1=grantor_id, k2=grantee_id, k3=contract)) if self.is_active(g)
        ]
        return found[-1] if found else None

    def grants_by(self, grantor_id: str) -> list[Grant]:
        return [Grant.from_dict(d) for d in self.db.find("grant", k1=grantor_id)]

    def add_deny_norm(self, owner_id: str, data_class: str) -> OwnerNorm:
        if not isinstance(data_class, str) or not _QUALIFIED.match(data_class):
            raise invalid("data class must look like contract@1/class")
        norm = OwnerNorm(id=new_id("nrm"), owner_id=owner_id, effect="deny", data_class=data_class, created_at=iso(self.clock.now()))
        self.db.put("norm", norm.id, norm, k1=owner_id)
        return norm

    def norms_of(self, owner_id: str) -> list[OwnerNorm]:
        return [OwnerNorm.from_dict(d) for d in self.db.find("norm", k1=owner_id)]
