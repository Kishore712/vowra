"""Consent Service. Consent is bound to a digest
of the exact proposal (S4): changing any detail changes the digest, so an old
signature cannot approve something else. Each consent is single-use and
expires."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from vowra.crypto.keys import verify_ed25519
from vowra.identity.identity import IdentityService
from vowra.model import ConsentRequest
from vowra.store.db import Db
from vowra.util.canonical import canonical_json, sha256_hex
from vowra.util.clock import Clock, iso, parse_time
from vowra.util.errors import VowraError, invalid, not_found
from vowra.util.ids import new_id


def consent_message(digest: str) -> str:
    """The exact text an owner signs: a domain-separated digest of the proposal."""
    return f"vowra-consent-v1:{digest}"


def digest_proposal(obj: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(obj))


def describe_proposal(obj: dict[str, Any], counterparty_name: str) -> str:
    """Renders the human-readable text from the same object that is signed."""
    d = obj.get("details", {})
    when = ""
    if d.get("start") and d.get("end"):
        when = f"{str(d['start']).replace('T', ' ')[:16]}–{str(d['end'])[11:16]} UTC"
    fmt = f", {str(d['format']).replace('_', ' ')}" if d.get("format") else ""
    what = str(obj["op"]).removeprefix("propose_").replace("_", " ")
    return f"{counterparty_name} proposes a {what}: {when}{fmt} (revision r{obj['revision']})"


class ConsentService:
    def __init__(self, db: Db, clock: Clock, identity: IdentityService) -> None:
        self.db = db
        self.clock = clock
        self.identity = identity

    def request(self, owner_id: str, obj: dict[str, Any], ttl_hours: float) -> ConsentRequest:
        now = self.clock.now()
        req = ConsentRequest(
            id=new_id("cns"),
            owner_id=owner_id,
            interaction_id=str(obj["interaction_id"]),
            revision=int(obj["revision"]),
            object=obj,
            digest=digest_proposal(obj),
            status="pending",
            expires_at=iso(now + timedelta(hours=ttl_hours)),
            created_at=iso(now),
        )
        self.save(req)
        return req

    def get(self, consent_id: str) -> ConsentRequest:
        d = self.db.get("consent", consent_id)
        if d is None:
            raise not_found("consent request")
        return ConsentRequest.from_dict(d)

    def _expired(self, c: ConsentRequest) -> bool:
        return parse_time(c.expires_at) <= self.clock.now()

    def pending_for(self, owner_id: str) -> list[ConsentRequest]:
        out = []
        for c in (ConsentRequest.from_dict(d) for d in self.db.find("consent", k1=owner_id)):
            if c.status != "pending":
                continue
            if self._expired(c):
                c.status = "expired"
                self.save(c)
                continue
            out.append(c)
        return out

    def for_interaction(self, interaction_id: str) -> list[ConsentRequest]:
        return [ConsentRequest.from_dict(d) for d in self.db.find("consent", k2=interaction_id)]

    def verify_approval(self, owner_id: str, consent_id: str, signature: str) -> ConsentRequest:
        """Verifies an approval signed by the owner's root key over the digest.
        Does not mark it used: that happens at t* together with the commitment."""
        c = self.get(consent_id)
        if c.owner_id != owner_id:
            raise not_found("consent request")
        if c.status != "pending":
            raise VowraError("conflict", f"consent is {c.status}")
        if self._expired(c):
            c.status = "expired"
            self.save(c)
            raise VowraError("lapsed", "consent request expired")
        if digest_proposal(c.object) != c.digest:
            raise VowraError("internal", "consent object altered")
        owner = self.identity.get_owner(owner_id)
        if not isinstance(signature, str) or not verify_ed25519(owner.public_key_hex, consent_message(c.digest), signature):
            raise VowraError("auth", "consent signature does not match this proposal")
        c.signature = signature
        c.status = "approved"
        return c

    def is_valid_for(self, consent_id: str, obj: dict[str, Any]) -> bool:
        """S4 at t*: a valid, unexpired, unused, correctly signed consent for this exact object."""
        d = self.db.get("consent", consent_id)
        if d is None:
            return False
        c = ConsentRequest.from_dict(d)
        if c.status != "approved" or not c.signature or self._expired(c) or c.digest != digest_proposal(obj):
            return False
        owner = self.identity.get_owner(c.owner_id)
        return verify_ed25519(owner.public_key_hex, consent_message(c.digest), c.signature)

    def mark_used(self, c: ConsentRequest) -> None:
        c.status = "used"
        self.save(c)

    def decline(self, owner_id: str, consent_id: str) -> ConsentRequest:
        c = self.get(consent_id)
        if c.owner_id != owner_id:
            raise not_found("consent request")
        if c.status != "pending":
            raise invalid(f"consent is {c.status}")
        c.status = "declined"
        self.save(c)
        return c

    def withdraw(self, interaction_id: str) -> None:
        for c in self.for_interaction(interaction_id):
            if c.status == "pending":
                c.status = "withdrawn"
                self.save(c)

    def save(self, c: ConsentRequest) -> None:
        self.db.put("consent", c.id, c, k1=c.owner_id, k2=c.interaction_id)
