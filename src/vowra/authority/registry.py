"""Stores the mandates owners register for their agents. A hosted assistant
cannot hold a token, so the Gateway keeps it for the connection; an SDK agent
may present its own, possibly attenuated, token instead."""

from __future__ import annotations

from vowra.authority.mandates import MandateCheck, MandateRequest, read_mandate, verify_mandate
from vowra.identity.identity import IdentityService
from vowra.model import MandateRecord
from vowra.store.db import Db
from vowra.util.clock import Clock, iso
from vowra.util.errors import VowraError, invalid, not_found


class MandateRegistry:
    def __init__(self, db: Db, clock: Clock, identity: IdentityService) -> None:
        self.db = db
        self.clock = clock
        self.identity = identity

    def register(self, owner_id: str, token: str) -> MandateRecord:
        owner = self.identity.get_owner(owner_id)
        try:
            claims = read_mandate(token, owner.public_key_hex)
        except Exception:
            raise invalid("mandate is not signed by your root key or is malformed") from None
        if claims.owner_id != owner_id:
            raise invalid("mandate names a different owner")
        agent = self.identity.get_agent(claims.agent_id)
        if agent.owner_id != owner_id:
            raise VowraError("not_permitted", "mandate is for another owner's agent")
        if claims.expires_at <= iso(self.clock.now()):
            raise invalid("mandate already expired")
        rec = MandateRecord(
            id=f"mdt_{claims.revocation_ids[0][:32]}",
            owner_id=owner_id,
            agent_id=claims.agent_id,
            token=token,
            rights=[list(r) for r in claims.rights],
            counterparties=claims.counterparties,
            expires_at=claims.expires_at,
            revocation_ids=claims.revocation_ids,
            status="active",
            created_at=iso(self.clock.now()),
        )
        self.db.put("mandate", rec.id, rec, k1=owner_id, k2=claims.agent_id)
        return rec

    def active_for(self, agent_id: str) -> MandateRecord | None:
        now = iso(self.clock.now())
        found = [
            m
            for m in (MandateRecord.from_dict(d) for d in self.db.find("mandate", k2=agent_id))
            if m.status == "active" and not self.is_revoked_id(m.revocation_ids[0]) and m.expires_at > now
        ]
        return found[-1] if found else None

    def of(self, owner_id: str) -> list[MandateRecord]:
        return [MandateRecord.from_dict(d) for d in self.db.find("mandate", k1=owner_id)]

    def revoke(self, owner_id: str, mandate_id: str) -> None:
        d = self.db.get("mandate", mandate_id)
        if d is None or d["owner_id"] != owner_id:
            raise not_found("mandate")
        m = MandateRecord.from_dict(d)
        m.status = "revoked"
        self.db.put("mandate", m.id, m, k1=m.owner_id, k2=m.agent_id)
        # Revoking the authority block's id revokes every token derived from it.
        self.identity.revoke("mandate", m.revocation_ids[0], owner_id)

    def is_revoked_id(self, revocation_id: str) -> bool:
        return self.identity.is_revoked("mandate", revocation_id)

    def check(
        self, owner_public_key_hex: str, agent_id: str, contract: str, op: str, counterparty_pid: str, presented: str | None = None
    ) -> MandateCheck:
        """Verifies `presented` (or the stored mandate) for one request."""
        token = presented
        if token is None:
            rec = self.active_for(agent_id)
            token = rec.token if rec else None
        if token is None:
            return MandateCheck(False, kind="invalid", reason="no active mandate for this agent")
        req = MandateRequest(agent_id=agent_id, contract=contract, op=op, counterparty_pid=counterparty_pid, now=self.clock.now())
        return verify_mandate(token, owner_public_key_hex, req, self.is_revoked_id)
