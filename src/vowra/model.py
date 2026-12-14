"""Stored records. Each is a dataclass that round-trips through JSON."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Literal, Self

Provenance = Literal["source", "agent", "human", "service"]


class Doc:
    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)  # type: ignore[call-overload,no-any-return]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Self:
        names = {f.name for f in dataclasses.fields(cls)}  # type: ignore[arg-type]
        return cls(**{k: v for k, v in d.items() if k in names})


@dataclass
class Owner(Doc):
    id: str
    display_name: str
    #: Owner root key (the v0.1 stand-in for a passkey): hex Ed25519 public key.
    public_key_hex: str
    #: Coalition budget per contract data class ("meet@1/availability"), per week.
    coalition_budgets: dict[str, float]
    #: Secret for keyed selection of canonical answers. Never leaves the server.
    selection_secret: str
    created_at: str

    def public(self) -> dict[str, Any]:
        d = self.to_dict()
        d.pop("selection_secret")
        return d


@dataclass
class Agent(Doc):
    id: str
    owner_id: str
    label: str
    kind: Literal["hosted", "sdk"]
    assurance: Literal["hosted", "sdk-key"]
    created_at: str
    #: SDK agents sign their requests with this key.
    public_key_hex: str | None = None


@dataclass
class Connection(Doc):
    id: str
    agent_id: str
    owner_id: str
    token_hash: str
    created_at: str


@dataclass
class Relationship(Doc):
    id: str
    owners: list[str]
    #: pids[owner_id] = the identifier the other side uses to address owner_id.
    pids: dict[str, str]
    names: dict[str, str]
    status: Literal["active", "ended"]
    created_at: str

    def other(self, owner_id: str) -> str:
        return self.owners[1] if self.owners[0] == owner_id else self.owners[0]


@dataclass
class Invitation(Doc):
    id: str
    token_hash: str
    inviter_id: str
    contracts: list[str]
    expires_at: str
    used_at: str | None = None


@dataclass
class Grant(Doc):
    id: str
    relationship_id: str
    grantor_id: str
    grantee_id: str
    contract: str
    ops: list[str]
    #: Per-contact allotment per data class per weekly epoch (P3, P4).
    budgets: dict[str, float]
    rate_limit_per_hour: int
    version: int
    status: Literal["active", "revoked"]
    created_at: str
    auto_release_max_bits: float | None = None


@dataclass
class OwnerNorm(Doc):
    id: str
    owner_id: str
    effect: Literal["deny"]
    #: Contract-qualified data class, such as "meet@1/meeting_format".
    data_class: str
    created_at: str


@dataclass
class MandateRecord(Doc):
    id: str
    owner_id: str
    agent_id: str
    token: str
    rights: list[list[str]]
    counterparties: list[str]
    expires_at: str
    revocation_ids: list[str]
    status: Literal["active", "revoked"]
    created_at: str


InteractionState = Literal[
    "admitted",
    "awaiting_fulfilment",
    "awaiting_consent",
    "answered",
    "delivered",
    "refused",
    "lapsed",
    "confirmed",
    "declined",
    "superseded",
    "active",
    "ended",
]


@dataclass
class Interaction(Doc):
    id: str
    contract: str
    op: str
    primitive: str
    relationship_id: str
    requester_id: str
    responder_id: str
    requester_agent_id: str
    requester_connection_id: str
    params: dict[str, Any]
    state: InteractionState
    created_at: str
    updated_at: str
    decision_ids: list[str] = field(default_factory=list)
    #: Token the SDK agent presented, if it used an attenuated mandate.
    presented_mandate: str | None = None
    path: Literal["source", "agent", "human"] | None = None
    result: dict[str, Any] | None = None
    provenance: dict[str, str] | None = None
    refusal_code: str | None = None
    revision: int | None = None
    #: ProposalObject as a plain dict: exactly the object whose digest is signed.
    proposal: dict[str, Any] | None = None
    consent_ids: list[str] | None = None

    def view_for(self, owner_id: str) -> dict[str, Any]:
        """What a participant may see. Credentials and the other side's agent
        and connection identifiers are never shown."""
        d = self.to_dict()
        d.pop("presented_mandate")
        if owner_id != self.requester_id:
            d.pop("requester_agent_id")
            d.pop("requester_connection_id")
        return d


@dataclass
class Release(Doc):
    ref: str
    interaction_id: str
    discloser_id: str
    recipient_id: str
    contract: str
    op: str
    slot: dict[str, str]
    created_at: str
    expires_at: str


@dataclass
class FulfilmentTask(Doc):
    id: str
    interaction_id: str
    owner_id: str
    contract: str
    op: str
    path: Literal["agent", "human"]
    #: Neutral summary built only from typed fields, never from peer text.
    summary: str
    status: Literal["pending", "answered", "lapsed"]
    deadline: str
    created_at: str
    suggested_answer: dict[str, Any] | None = None


@dataclass
class ConsentRequest(Doc):
    id: str
    owner_id: str
    interaction_id: str
    revision: int
    object: dict[str, Any]
    digest: str
    status: Literal["pending", "approved", "declined", "used", "expired", "withdrawn"]
    expires_at: str
    created_at: str
    signature: str | None = None


@dataclass
class Effect(Doc):
    id: str
    idempotency_key: str
    interaction_id: str
    owner_id: str
    action: str
    details: dict[str, Any]
    state: Literal["intent", "done", "failed", "outcome_unknown"]
    created_at: str
    updated_at: str
    external_id: str | None = None


@dataclass
class Subscription(Doc):
    id: str
    interaction_id: str
    contract: str
    op: str
    requester_id: str
    responder_id: str
    relationship_id: str
    params: dict[str, Any]
    last_answer_hash: str
    status: Literal["active", "ended"]
    created_at: str


@dataclass
class Revocation(Doc):
    id: str
    object_type: Literal["grant", "mandate", "relationship", "connection", "agent"]
    object_id: str
    owner_id: str
    epoch: int
    at: str


UpdateType = Literal["result", "refused", "awaiting_consent", "confirmed", "declined", "lapsed", "effect", "delivery", "watch"]
