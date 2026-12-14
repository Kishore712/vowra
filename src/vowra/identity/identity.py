"""Identity Service: owners, agents, connections,
service signing keys and the revocation registry (S5)."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Final, Literal

from vowra.crypto.keys import Ed25519KeyPair, verify_ed25519
from vowra.model import Agent, Connection, Owner, Revocation
from vowra.store.db import Db
from vowra.util.canonical import sha256_hex
from vowra.util.clock import Clock, iso
from vowra.util.errors import VowraError, invalid, not_found
from vowra.util.ids import new_id, new_secret_token

ServiceComponent = Literal["gateway", "pdp", "disclosure", "consent", "executor", "log"]
SERVICE_COMPONENTS: Final[tuple[ServiceComponent, ...]] = ("gateway", "pdp", "disclosure", "consent", "executor", "log")
ObjectType = Literal["grant", "mandate", "relationship", "connection", "agent"]

DEFAULT_COALITION_BUDGETS: Final[dict[str, float]] = {"meet@1/availability": 96, "meet@1/meeting_format": 16}
_HEX_KEY = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class AuthenticatedAgent:
    owner: Owner
    agent: Agent
    connection: Connection

    @property
    def assurance(self) -> str:
        return self.agent.assurance


class IdentityService:
    def __init__(self, db: Db, clock: Clock) -> None:
        self.db = db
        self.clock = clock
        self._service_keys: dict[ServiceComponent, Ed25519KeyPair] = {}
        for c in SERVICE_COMPONENTS:
            stored = db.get_meta(f"servicekey:{c}")
            kp = Ed25519KeyPair.from_seed_hex(stored) if stored else Ed25519KeyPair.generate()
            if not stored:
                db.set_meta(f"servicekey:{c}", kp.seed_hex())
            self._service_keys[c] = kp

    def service_key(self, component: ServiceComponent) -> Ed25519KeyPair:
        return self._service_keys[component]

    def service_public_keys(self) -> dict[str, str]:
        return {c: k.public_key_hex for c, k in self._service_keys.items()}

    # -- owners -----------------------------------------------------------------

    def register_owner(self, display_name: str, public_key_hex: str) -> Owner:
        if not isinstance(public_key_hex, str) or not _HEX_KEY.match(public_key_hex):
            raise invalid("public_key_hex must be a 32-byte Ed25519 key in hex")
        name = display_name.strip()
        if not 0 < len(name) <= 80:
            raise invalid("display_name must be 1-80 characters")
        if self.db.find("owner", k1=public_key_hex):
            raise VowraError("conflict", "key already registered")
        owner = Owner(
            id=new_id("own"),
            display_name=name,
            public_key_hex=public_key_hex,
            coalition_budgets=dict(DEFAULT_COALITION_BUDGETS),
            selection_secret=secrets.token_hex(32),
            created_at=iso(self.clock.now()),
        )
        self.db.put("owner", owner.id, owner, k1=public_key_hex)
        return owner

    def get_owner(self, owner_id: str) -> Owner:
        o = self.find_owner(owner_id)
        if o is None:
            raise not_found("owner")
        return o

    def find_owner(self, owner_id: str) -> Owner | None:
        d = self.db.get("owner", owner_id)
        return None if d is None else Owner.from_dict(d)

    def set_coalition_budget(self, owner_id: str, data_class: str, budget: float) -> Owner:
        owner = self.get_owner(owner_id)
        owner.coalition_budgets[data_class] = budget
        self.db.put("owner", owner.id, owner, k1=owner.public_key_hex)
        return owner

    # -- agents and connections ----------------------------------------------------

    def create_agent(self, owner_id: str, label: str, kind: Literal["hosted", "sdk"], public_key_hex: str | None = None) -> Agent:
        self.get_owner(owner_id)
        if kind not in ("hosted", "sdk"):
            raise invalid("kind must be hosted or sdk")
        if kind == "sdk" and (public_key_hex is None or not _HEX_KEY.match(public_key_hex)):
            raise invalid("sdk agents need an Ed25519 public key")
        agent = Agent(
            id=new_id("agt"),
            owner_id=owner_id,
            label=(label or "").strip()[:80] or "agent",
            kind=kind,
            assurance="sdk-key" if kind == "sdk" else "hosted",
            created_at=iso(self.clock.now()),
            public_key_hex=public_key_hex if kind == "sdk" else None,
        )
        self.db.put("agent", agent.id, agent, k1=owner_id)
        return agent

    def get_agent(self, agent_id: str) -> Agent:
        d = self.db.get("agent", agent_id)
        if d is None:
            raise not_found("agent")
        return Agent.from_dict(d)

    def agents_of(self, owner_id: str) -> list[Agent]:
        return [a for a in (Agent.from_dict(d) for d in self.db.find("agent", k1=owner_id)) if not self.is_revoked("agent", a.id)]

    def all_agents_of(self, owner_id: str) -> list[Agent]:
        return [Agent.from_dict(d) for d in self.db.find("agent", k1=owner_id)]

    def create_connection(self, owner_id: str, agent_id: str) -> tuple[Connection, str]:
        """Creates a connection; its bearer token is returned once and only its hash is stored."""
        agent = self.get_agent(agent_id)
        if agent.owner_id != owner_id:
            raise VowraError("not_permitted", "agent belongs to another owner")
        token = new_secret_token("vwc")
        conn = Connection(
            id=new_id("con"), agent_id=agent_id, owner_id=owner_id, token_hash=sha256_hex(token), created_at=iso(self.clock.now())
        )
        self.db.put("connection", conn.id, conn, k1=conn.token_hash, k2=agent_id)
        return conn, token

    def authenticate_connection(self, token: str) -> AuthenticatedAgent:
        found = self.db.find("connection", k1=sha256_hex(token or ""))
        conn = Connection.from_dict(found[0]) if found else None
        if conn is None or self.is_revoked("connection", conn.id):
            raise VowraError("auth", "invalid connection token")
        agent = self.get_agent(conn.agent_id)
        if self.is_revoked("agent", agent.id):
            raise VowraError("auth", "agent revoked")
        return AuthenticatedAgent(owner=self.get_owner(conn.owner_id), agent=agent, connection=conn)

    def verify_agent_signature(self, agent: Agent, message: str, signature: str) -> bool:
        return agent.public_key_hex is not None and verify_ed25519(agent.public_key_hex, message, signature)

    # -- revocation registry (S5) -------------------------------------------------------

    def revoke(self, object_type: ObjectType, object_id: str, owner_id: str) -> Revocation:
        rid = f"{object_type}:{object_id}"
        existing = self.db.get("revocation", rid)
        if existing:
            return Revocation.from_dict(existing)
        epoch = self.epoch() + 1
        self.db.set_meta("revocation_epoch", str(epoch))
        r = Revocation(id=rid, object_type=object_type, object_id=object_id, owner_id=owner_id, epoch=epoch, at=iso(self.clock.now()))
        self.db.put("revocation", rid, r, k1=owner_id, k2=object_type)
        return r

    def is_revoked(self, object_type: ObjectType, object_id: str) -> bool:
        return self.db.get("revocation", f"{object_type}:{object_id}") is not None

    def epoch(self) -> int:
        """Global revocation epoch. Every decision records the epoch it saw."""
        return int(self.db.get_meta("revocation_epoch") or "0")
