"""Owner Console API. Everything here is done by
the owner (in v0.1, requests signed with the owner's root key), never by an
agent: granting, revoking, consenting and answering questions."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Any, Literal

from vowra.authority.grants import GrantInput
from vowra.consent.consent import consent_message
from vowra.fulfilment.calendar import Interval, normalise_intervals
from vowra.model import Effect, Grant, Interaction, OwnerNorm, Relationship
from vowra.util.errors import VowraError, invalid, not_found

if TYPE_CHECKING:
    from vowra.app import Services
    from vowra.gateway.gateway import Gateway


class OwnerConsole:
    def __init__(self, services: Services, gateway: Gateway) -> None:
        self.s = services
        self.gateway = gateway

    # ----------------------------------------------------- owners and agents

    def register_owner(self, display_name: str, public_key_hex: str) -> dict[str, Any]:
        return self.s.identity.register_owner(display_name, public_key_hex).public()

    def create_agent(self, owner_id: str, label: str, kind: Literal["hosted", "sdk"], public_key_hex: str | None = None) -> dict[str, Any]:
        return self.s.identity.create_agent(owner_id, label, kind, public_key_hex).to_dict()

    def agents(self, owner_id: str) -> list[dict[str, Any]]:
        return [{**a.to_dict(), "revoked": self.s.identity.is_revoked("agent", a.id)} for a in self.s.identity.all_agents_of(owner_id)]

    def revoke_agent(self, owner_id: str, agent_id: str) -> None:
        """Revoking an agent stops it at once, including requests in flight (S5)."""
        agent = self.s.identity.get_agent(agent_id)
        if agent.owner_id != owner_id:
            raise not_found("agent")
        self.s.identity.revoke("agent", agent_id, owner_id)

    def create_connection(self, owner_id: str, agent_id: str) -> dict[str, str]:
        conn, token = self.s.identity.create_connection(owner_id, agent_id)
        return {"connection_id": conn.id, "token": token}

    def register_mandate(self, owner_id: str, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not token:
            raise invalid("token required")
        m = self.s.mandates.register(owner_id, token)
        return {"id": m.id, "agent_id": m.agent_id, "rights": m.rights, "counterparties": m.counterparties, "expires_at": m.expires_at}

    def mandates(self, owner_id: str) -> list[dict[str, Any]]:
        return [{k: v for k, v in m.to_dict().items() if k != "token"} for m in self.s.mandates.of(owner_id)]

    def revoke_mandate(self, owner_id: str, mandate_id: str) -> None:
        self.s.mandates.revoke(owner_id, mandate_id)

    def set_coalition_budget(self, owner_id: str, data_class: str, budget: Any) -> dict[str, Any]:
        if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not math.isfinite(budget) or budget < 0:
            raise invalid("budget must be a non-negative number")
        if not isinstance(data_class, str) or "/" not in data_class:
            raise invalid("data_class must look like contract@1/class")
        granted = sum(g.budgets.get(data_class, 0) for g in self.s.authority.grants_by(owner_id) if self.s.authority.is_active(g))
        if granted > budget:
            raise VowraError("conflict", f"active grants already allot {granted:g}; lower or revoke them first")
        return self.s.identity.set_coalition_budget(owner_id, data_class, budget).public()

    def connect_calendar(self, owner_id: str, busy: list[Interval] | None = None) -> None:
        """Stand-in for connecting a calendar over OAuth: read-only free/busy plus event writes."""
        self.s.identity.get_owner(owner_id)
        self.s.calendar.connect(owner_id, _intervals(busy or []))

    def set_busy(self, owner_id: str, busy: list[Interval]) -> None:
        if not self.s.calendar.is_connected(owner_id):
            raise invalid("calendar not connected")
        self.s.calendar.set_busy(owner_id, _intervals(busy))
        self.gateway.refresh_watches()

    def calendar_events(self, owner_id: str) -> list[dict[str, Any]]:
        return self.s.calendar.events(owner_id)

    # ------------------------------------------------------------- contacts

    def create_invitation(self, owner_id: str, contracts: list[str], ttl_days: int = 7) -> dict[str, Any]:
        if not isinstance(contracts, list) or not all(isinstance(c, str) and c in self.s.contracts for c in contracts):
            raise invalid("contracts must be a list of known contract ids")
        inv, token = self.s.directory.create_invitation(owner_id, contracts, ttl_days)
        return {"invitation_id": inv.id, "token": token, "expires_at": inv.expires_at}

    def accept_invitation(self, owner_id: str, token: str) -> dict[str, Any]:
        rel = self.s.directory.accept_invitation(token, owner_id)
        other = rel.other(owner_id)
        return {"relationship_id": rel.id, "contact": rel.pids[other], "display_name": rel.names[other]}

    def contacts(self, owner_id: str) -> list[dict[str, Any]]:
        return [c.to_dict() for c in self.s.directory.contacts_of(owner_id)]

    def end_relationship(self, owner_id: str, contact_pid: str) -> None:
        rel, _ = self._resolve(owner_id, contact_pid)
        self.s.directory.end_relationship(owner_id, rel.id)

    # --------------------------------------------------------------- grants

    def grant(self, owner_id: str, *, contact: str, contract: str, ops: list[str], budgets: dict[str, float] | None = None,
              rate_limit_per_hour: int = 60, auto_release_max_bits: float | None = None) -> Grant:  # fmt: skip
        rel, _ = self._resolve(owner_id, contact)
        if not isinstance(ops, list) or not all(isinstance(o, str) for o in ops):
            raise invalid("ops must be a list of op names")
        if budgets is not None and not isinstance(budgets, dict):
            raise invalid("budgets must be an object")
        if auto_release_max_bits is not None and (
            isinstance(auto_release_max_bits, bool) or not isinstance(auto_release_max_bits, (int, float))
        ):
            raise invalid("auto_release_max_bits must be a number")
        return self.s.authority.create_grant(
            owner_id, GrantInput(rel.id, contract, ops, dict(budgets or {}), rate_limit_per_hour, auto_release_max_bits)
        )

    def grants(self, owner_id: str) -> list[dict[str, Any]]:
        return [{**g.to_dict(), "active": self.s.authority.is_active(g)} for g in self.s.authority.grants_by(owner_id)]

    def revoke_grant(self, owner_id: str, grant_id: str) -> None:
        self.s.authority.revoke_grant(owner_id, grant_id)

    def add_deny_norm(self, owner_id: str, data_class: str) -> OwnerNorm:
        return self.s.authority.add_deny_norm(owner_id, data_class)

    # ------------------------------------------------------ consent (S4)

    def pending_consents(self, owner_id: str) -> list[dict[str, Any]]:
        """Pending approvals, each with the exact text to sign."""
        out = []
        for c in self.s.consent.pending_for(owner_id):
            ix = self.gateway.get_interaction(c.interaction_id)
            out.append({
                "id": c.id,
                "interaction_id": c.interaction_id,
                "revision": c.revision,
                "text": self.gateway.describe_proposal_for(owner_id, ix),
                "object": c.object,
                "digest": c.digest,
                "signing_message": consent_message(c.digest),
                "expires_at": c.expires_at,
            })  # fmt: skip
        return out

    def approve_consent(self, owner_id: str, consent_id: str, signature: str) -> tuple[Interaction, list[Effect]]:
        return self.gateway.confirm_proposal(owner_id, consent_id, signature)

    def decline_consent(self, owner_id: str, consent_id: str) -> Interaction:
        return self.gateway.decline_proposal(owner_id, consent_id)

    # ------------------------------------------------------ questions (H)

    def questions(self, owner_id: str) -> list[dict[str, Any]]:
        out = []
        for t in self.s.tasks.pending(owner_id, "human"):
            returns = self.s.contracts[t.contract].ops[t.op].returns
            out.append({**t.to_dict(), "returns": {k: v.to_dict() for k, v in returns.items()}})
        return out

    def answer_question(self, owner_id: str, task_id: str, answer: Any) -> Interaction:
        return self.gateway.answer_as_owner(owner_id, task_id, answer)

    # ----------------------------------------------------- observability

    def receipts(self, owner_id: str, with_proofs: bool = False) -> list[dict[str, Any]]:
        rs = self.s.recorder.receipts_of(owner_id)
        return [self.s.recorder.with_proof(r) for r in rs] if with_proofs else rs

    def activity(self, owner_id: str) -> list[dict[str, Any]]:
        """Owner-only reasons for decisions on requests made to this owner (P4: never shown to the contact)."""
        return self.s.db.find("decision_detail", k1=owner_id)

    def exposure(self, owner_id: str) -> dict[str, Any]:
        """What each contact has learned from this owner this week, per data class."""
        contacts = {}
        for c in self.s.directory.contacts_of(owner_id):
            resolved = self.s.directory.resolve_contact(owner_id, c.pid)
            if resolved:
                contacts[resolved[1]] = c
        rows = []
        for row in self.s.exposure.ledger_of(owner_id):
            contact = contacts.get(row.recipient_id)
            grant = self.s.authority.active_grant(owner_id, row.recipient_id, row.class_key.split("/")[0])
            rows.append({
                "contact": contact.pid if contact else None,
                "display_name": contact.display_name if contact else None,
                "data_class": row.class_key,
                "measure": row.measure,
                "used": row.committed,
                "allotment": grant.budgets.get(row.class_key, 0) if grant else 0,
            })  # fmt: skip
        return {"epoch": self.s.exposure.epoch(), "coalition_budgets": self.s.identity.get_owner(owner_id).coalition_budgets, "rows": rows}

    def interaction(self, owner_id: str, interaction_id: str) -> dict[str, Any]:
        return self.gateway.interaction_for(owner_id, interaction_id).view_for(owner_id)

    def updates(self, owner_id: str, after: int = 0) -> list[dict[str, Any]]:
        return self.s.updates.list(owner_id, after)

    def effects(self, owner_id: str, interaction_id: str) -> list[Effect]:
        self.gateway.interaction_for(owner_id, interaction_id)
        return [e for e in self.s.executor.effects_for(interaction_id) if e.owner_id == owner_id]

    def _resolve(self, owner_id: str, contact_pid: str) -> tuple[Relationship, str]:
        r = self.s.directory.resolve_contact(owner_id, contact_pid) if isinstance(contact_pid, str) else None
        if r is None:
            raise not_found("contact")
        return r


def _intervals(busy: Any) -> list[Interval]:
    if not isinstance(busy, list):
        raise invalid("busy must be a list of {start, end}")
    out: list[Interval] = []
    for b in busy:
        if not isinstance(b, dict) or not isinstance(b.get("start"), str) or not isinstance(b.get("end"), str):
            raise invalid("busy must be a list of {start, end}")
        out.append(Interval(start=b["start"], end=b["end"]))
    try:
        normalise_intervals(out)
    except ValueError as e:
        raise invalid(f"busy interval invalid: {e}") from None
    return out
