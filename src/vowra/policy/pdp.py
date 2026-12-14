"""Policy Decision Point. One function decides
every request, and every decision is signed and logged, refusals included."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from vowra.authority.grants import AuthorityStore, qualified
from vowra.contracts.types import CompiledContract, OpDef
from vowra.directory.directory import Directory
from vowra.exposure.accountant import ExposureAccountant, LedgerKey
from vowra.identity.identity import IdentityService
from vowra.model import Grant, Relationship
from vowra.policy.cedar import CedarContext, PolicyEngine
from vowra.store.db import Db
from vowra.tlog.receipts import Recorder
from vowra.util.canonical import digest_of
from vowra.util.clock import Clock, iso
from vowra.util.ids import new_id

DecisionResult = Literal["allow", "refuse", "needs_consent", "degrade"]


@dataclass(frozen=True)
class ConsentState:
    required: bool
    valid: bool


@dataclass(frozen=True)
class DecisionInput:
    """Everything the decision function may look at. There is deliberately no
    field for anything a peer wrote: a decision depends on a request only
    through authenticated identities and schema-validated parameters (S7), and
    never on observer or adapter input (S9)."""

    phase: Literal["admit", "commit"]
    interaction_id: str
    contract: CompiledContract
    op: OpDef
    requester_id: str
    #: Owner whose data flows (responder for ask/watch, requester for tell).
    discloser_id: str
    #: Owner whose grant authorises the request (responder, or the recipient for tell).
    grantor_id: str
    relationship: Relationship
    #: S1: connection authenticated and mandate chain verified at this moment.
    authenticated: bool
    #: The requester's own mandate covers this contract, op and contact.
    mandate_covers: bool
    consent: ConsentState | None = None
    #: Worst-case exposure this request could add.
    worst_exposure: float | None = None
    #: True when the projection can answer with less instead of refusing.
    degradable: bool = False


@dataclass
class Decision:
    result: DecisionResult
    code: str | None = None
    grant: Grant | None = None
    allotment: float | None = None
    remaining: float | None = None
    class_key: str | None = None
    #: Full reasons, shown only to the grantor (P4).
    owner_detail: list[str] = field(default_factory=list)
    record: dict[str, Any] = field(default_factory=dict)


class PolicyDecisionPoint:
    def __init__(
        self,
        db: Db,
        clock: Clock,
        identity: IdentityService,
        directory: Directory,
        authority: AuthorityStore,
        engine: PolicyEngine,
        exposure: ExposureAccountant,
        recorder: Recorder,
    ) -> None:
        self.db = db
        self.clock = clock
        self.identity = identity
        self.directory = directory
        self.authority = authority
        self.engine = engine
        self.exposure = exposure
        self.recorder = recorder

    def evaluate(self, inp: DecisionInput) -> Decision:
        """Pure evaluation of the decision rule, in order. Does not log."""
        detail: list[str] = []
        # 1. S1 authenticated origin.
        if not inp.authenticated:
            detail.append("authentication or mandate verification failed")
            return Decision("refuse", "auth", owner_detail=detail)
        # 2. Relationship active.
        if not self.directory.is_active(inp.relationship):
            detail.append("relationship is not active")
            return Decision("refuse", "generic", owner_detail=detail)
        # 3. Authority: mandate (the requester's own limit, checked by Biscuit),
        #    then grant ∩ contract norms ∩ owner norms (Cedar).
        if not inp.mandate_covers:
            detail.append("the requester's mandate does not cover this request")
            return Decision("refuse", "not_permitted", owner_detail=detail)
        grant = self.authority.active_grant(inp.grantor_id, inp.requester_id, inp.contract.id)
        if grant is None or inp.op.name not in grant.ops:
            detail.append(f"no active grant for {inp.contract.id}:{inp.op.name}")
            return Decision("refuse", "not_permitted", owner_detail=detail)
        class_key = qualified(inp.contract.id, inp.op.data_class) if inp.op.data_class else ""
        policies = self.engine.policy_set_for([grant], self.authority.norms_of(inp.discloser_id))
        cedar = self.engine.authorize(
            inp.requester_id,
            inp.contract.id,
            inp.op.name,
            inp.grantor_id,
            CedarContext(relationship_active=True, data_class=class_key, recipient_is_contact=True),
            policies,
        )
        if not cedar.allowed:
            why = ", ".join(cedar.reasons) or "; ".join(cedar.errors) or "no permit"
            detail.append(f"policy denied: {why}")
            return Decision("refuse", "not_permitted", grant=grant, owner_detail=detail)
        detail.append(f"permitted by {', '.join(cedar.reasons)}")
        # 4. Exact consent (S4).
        if inp.consent is not None and inp.consent.required and not inp.consent.valid:
            detail.append("waiting for the owner's consent to this exact revision")
            return Decision("needs_consent", "needs_consent", grant=grant, owner_detail=detail)
        # 5. Cumulative exposure (P3) with per-contact allotments (P4).
        if inp.op.data_class and inp.worst_exposure is not None:
            measure = inp.contract.data_classes[inp.op.data_class].measure
            allotment = grant.budgets.get(class_key, 0.0)
            recipient = inp.grantor_id if inp.discloser_id == inp.requester_id else inp.requester_id
            remaining = self.exposure.remaining(LedgerKey(inp.discloser_id, recipient, class_key), measure, allotment, inp.interaction_id)
            if inp.worst_exposure > remaining + 1e-9:
                if inp.degradable and remaining >= 1:
                    detail.append(f"degraded: worst case {inp.worst_exposure} > remaining {remaining}")
                    return Decision("degrade", None, grant, allotment, remaining, class_key, detail)
                detail.append(f"exposure allotment exhausted ({allotment - remaining:g} of {allotment:g} used)")
                return Decision("refuse", "budget", grant, allotment, remaining, class_key, detail)
            return Decision("allow", None, grant, allotment, remaining, class_key, detail)
        return Decision("allow", grant=grant, owner_detail=detail)

    def decide(self, inp: DecisionInput) -> Decision:
        """Evaluates, signs and logs a decision. Call inside t* for commit-phase decisions."""
        d = self.evaluate(inp)
        worst = inp.worst_exposure
        record: dict[str, Any] = {
            "type": "decision",
            "decision_id": new_id("dec"),
            "component": "pdp",
            "phase": inp.phase,
            "interaction_id": inp.interaction_id,
            "contract": inp.contract.id,
            "op": inp.op.name,
            "primitive": inp.op.primitive,
            "result": d.result,
            "inputs_hash": digest_of(
                {
                    "contract": inp.contract.digest,
                    "grant": f"{d.grant.id}:v{d.grant.version}" if d.grant else None,
                    "norms": [n.id for n in self.authority.norms_of(inp.discloser_id)],
                    "epoch": self.identity.epoch(),
                    "exposure": {
                        "allotment": d.allotment,
                        "remaining": d.remaining,
                        # JSON has no infinity: record an unbounded worst case as a string.
                        "worst": worst if worst is None or worst != float("inf") else "inf",
                    },
                    "consent": None if inp.consent is None else {"required": inp.consent.required, "valid": inp.consent.valid},
                }
            ),
            "at": iso(self.clock.now()),
        }
        if d.code is not None:
            record["code"] = d.code
        with self.db.transaction():
            self.recorder.record(record, "pdp", [inp.requester_id, inp.grantor_id])
            self.db.put(
                "decision_detail",
                record["decision_id"],
                {
                    "decision_id": record["decision_id"],
                    "owner_id": inp.grantor_id,
                    "interaction_id": inp.interaction_id,
                    "detail": d.owner_detail,
                },
                k1=inp.grantor_id,
                k2=inp.interaction_id,
            )
        d.record = record
        return d
