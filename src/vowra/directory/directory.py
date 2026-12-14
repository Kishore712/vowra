"""Directory. People are found by invitation only
in v0.1. Accepting creates a relationship with fresh pairwise identifiers and
no grants."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import Any

from vowra.identity.identity import IdentityService
from vowra.model import Invitation, Relationship
from vowra.store.db import Db
from vowra.util.canonical import sha256_hex
from vowra.util.clock import Clock, iso, parse_time
from vowra.util.errors import VowraError, invalid, not_found
from vowra.util.ids import new_id, new_pairwise_id, new_secret_token


@dataclass(frozen=True)
class Contact:
    pid: str
    display_name: str
    relationship_id: str
    status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Directory:
    def __init__(self, db: Db, clock: Clock, identity: IdentityService) -> None:
        self.db = db
        self.clock = clock
        self.identity = identity

    def create_invitation(self, inviter_id: str, contracts: list[str], ttl_days: int = 7) -> tuple[Invitation, str]:
        self.identity.get_owner(inviter_id)
        if not 0 < ttl_days <= 30:
            raise invalid("ttl_days must be between 1 and 30")
        token = new_secret_token("vwi")
        inv = Invitation(
            id=new_id("inv"),
            token_hash=sha256_hex(token),
            inviter_id=inviter_id,
            contracts=list(contracts),
            expires_at=iso(self.clock.now() + timedelta(days=ttl_days)),
        )
        self.db.put("invitation", inv.id, inv, k1=inv.token_hash)
        return inv, token

    def accept_invitation(self, token: str, accepter_id: str) -> Relationship:
        """Accepting is a human decision made in the Owner Console; agents can only suggest contacts."""
        with self.db.transaction():
            found = self.db.find("invitation", k1=sha256_hex(token or ""))
            inv = Invitation.from_dict(found[0]) if found else None
            # The same refusal for unknown, used and expired tokens: nothing is confirmed.
            if inv is None or inv.used_at or parse_time(inv.expires_at) <= self.clock.now():
                raise VowraError("not_permitted", "invitation is not valid")
            if inv.inviter_id == accepter_id:
                raise invalid("cannot accept your own invitation")
            accepter = self.identity.get_owner(accepter_id)
            inviter = self.identity.get_owner(inv.inviter_id)
            if self.relationship_between(inviter.id, accepter.id):
                raise VowraError("conflict", "already connected")
            inv.used_at = iso(self.clock.now())
            self.db.put("invitation", inv.id, inv, k1=inv.token_hash)
            rel = Relationship(
                id=new_id("rsh"),
                owners=[inviter.id, accepter.id],
                pids={inviter.id: new_pairwise_id(), accepter.id: new_pairwise_id()},
                names={inviter.id: inviter.display_name, accepter.id: accepter.display_name},
                status="active",
                created_at=iso(self.clock.now()),
            )
            self.db.put("relationship", rel.id, rel, k1=inviter.id, k2=accepter.id)
            for owner_id in rel.owners:
                self.db.put("pid", rel.pids[owner_id], {"pid": rel.pids[owner_id], "relationship_id": rel.id, "owner_id": owner_id})
            return rel

    def get_relationship(self, rel_id: str) -> Relationship | None:
        d = self.db.get("relationship", rel_id)
        return None if d is None else Relationship.from_dict(d)

    def relationship_between(self, a: str, b: str) -> Relationship | None:
        found = self.db.find("relationship", k1=a, k2=b) or self.db.find("relationship", k1=b, k2=a)
        return Relationship.from_dict(found[0]) if found else None

    def resolve_contact(self, viewer_id: str, pid: str) -> tuple[Relationship, str] | None:
        """Resolves a pid that `viewer_id` uses to address a contact: (relationship, contact owner id)."""
        idx = self.db.get("pid", pid or "")
        if idx is None:
            return None
        rel = self.get_relationship(idx["relationship_id"])
        if rel is None or viewer_id not in rel.owners or idx["owner_id"] == viewer_id:
            return None
        return rel, str(idx["owner_id"])

    def is_active(self, rel: Relationship) -> bool:
        return rel.status == "active" and not self.identity.is_revoked("relationship", rel.id)

    def contacts_of(self, owner_id: str) -> list[Contact]:
        rels = [Relationship.from_dict(d) for d in self.db.find("relationship", k1=owner_id) + self.db.find("relationship", k2=owner_id)]
        out = []
        for rel in rels:
            other = rel.other(owner_id)
            out.append(Contact(rel.pids[other], rel.names[other], rel.id, "active" if self.is_active(rel) else "ended"))
        return out

    def end_relationship(self, owner_id: str, rel_id: str) -> None:
        rel = self.get_relationship(rel_id)
        if rel is None or owner_id not in rel.owners:
            raise not_found("relationship")
        rel.status = "ended"
        self.db.put("relationship", rel.id, rel, k1=rel.owners[0], k2=rel.owners[1])
        self.identity.revoke("relationship", rel.id, owner_id)
