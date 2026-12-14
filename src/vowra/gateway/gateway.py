"""Gateway. The single entry point for agent
requests. It runs each primitive's protocol: an admission decision, routing to
a fulfilment path, and the commit point t*, where the decision is evaluated
again in the same transaction that releases data or records a commitment."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal

from vowra.authority.grants import qualified
from vowra.authority.mandates import ANSWER_RIGHT
from vowra.consent.consent import describe_proposal, digest_proposal
from vowra.contracts.compiler import field_capacity_bits
from vowra.contracts.types import CompiledContract, MeasureKind, OpDef
from vowra.contracts.validate import validate_params, validate_returns
from vowra.executor.executor import EffectRequest
from vowra.exposure.accountant import LedgerKey
from vowra.fulfilment.disclosure import BudgetExhausted, Projection, ProjectionInput
from vowra.identity.identity import AuthenticatedAgent
from vowra.model import Effect, FulfilmentTask, Interaction, Relationship, Release, Subscription
from vowra.policy.pdp import ConsentState, Decision, DecisionInput
from vowra.util.canonical import digest_of
from vowra.util.clock import iso, parse_time
from vowra.util.errors import CounterpartyCode, VowraError, invalid, not_found
from vowra.util.ids import new_id

if TYPE_CHECKING:
    from vowra.app import Services

REFUSAL_MESSAGES: dict[str, str] = {
    "auth": "The request could not be authenticated.",
    "generic": "This contact is not available for this request.",
    "not_permitted": "This request is not permitted.",
    "budget": "No more of this information is available to you this week.",
    "needs_consent": "Waiting for the contact to approve.",
}

Path = Literal["source", "agent", "human"]


def tool_name(contract: CompiledContract, op: str) -> str:
    """Tool name generated from a contract op: meet@1 + ask_availability -> meet_ask_availability."""
    return f"{contract.tool_prefix}_{op}"


@dataclass
class InvokeRequest:
    #: The contact's pairwise id, as returned by contacts().
    contact: str
    contract: str
    op: str
    params: Any = None
    #: SDK agents may present their own (attenuated) mandate.
    mandate: str | None = None


@dataclass
class InvokeResult:
    interaction_id: str
    state: str
    message: str
    result: dict[str, Any] | None = None
    provenance: dict[str, str] | None = None
    code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"interaction_id": self.interaction_id, "state": self.state, "message": self.message}
        for k in ("result", "provenance", "code"):
            if getattr(self, k) is not None:
                out[k] = getattr(self, k)
        return out


@dataclass
class _Decide:
    consent: ConsentState | None = None
    worst_exposure: float | None = None
    degradable: bool = False


@dataclass
class _Confirmed:
    ix: Interaction
    ok: bool
    effects: list[Effect] = field(default_factory=list)


def describe_op(c: CompiledContract, o: OpDef) -> dict[str, Any]:
    return {
        "contract": c.id,
        "op": o.name,
        "tool": tool_name(c, o.name),
        "primitive": o.primitive,
        "effect": o.effect,
        "description": o.description,
        "params": {k: v.to_dict() for k, v in o.params.items()},
        "returns": {k: v.to_dict() for k, v in o.returns.items()},
    }


def worst_exposure(contract: CompiledContract, op: OpDef, params: dict[str, Any]) -> float:
    """Worst-case exposure of one answer. Atoms: every cell the
    largest possible answer could reveal. Bits: log2 |Range|."""
    if not op.data_class:
        return 0.0
    dc = contract.data_classes[op.data_class]
    if dc.measure == "bits":
        return sum(field_capacity_bits(p) for p in op.params.values()) if op.primitive == "tell" else op.capacity_bits
    grid = dc.grid_minutes or 30
    total = 0
    for r in op.returns.values():
        if r.type == "slot_list":
            duration = params.get("duration_minutes")
            d = duration if isinstance(duration, int) and not isinstance(duration, bool) else grid
            total += (r.max_items or 0) * math.ceil(d / grid)
        elif r.type == "day_list":
            total += r.max_items or 0
    return float(total)


def _provenance(op: OpDef, path: str) -> dict[str, str]:
    return dict.fromkeys(op.returns, path)


class Gateway:
    def __init__(self, services: Services) -> None:
        self.s = services

    # ---------------------------------------------------------------- describe

    def contacts(self, auth: AuthenticatedAgent) -> list[dict[str, Any]]:
        return [c.to_dict() for c in self.s.directory.contacts_of(auth.owner.id)]

    def describe(self, auth: AuthenticatedAgent, contact_pid: str | None = None) -> dict[str, Any]:
        """describe (effect: none). Without a contact: every op the service
        knows. With one: only the ops that contact granted to this owner and
        that this agent's mandate covers."""
        all_ops = [describe_op(c, o) for c in self.s.contracts.values() for o in c.ops.values() if o.trigger != "on_confirmed"]
        if not contact_pid:
            return {"ops": all_ops}
        resolved = self.s.directory.resolve_contact(auth.owner.id, contact_pid)
        if resolved is None or not self.s.directory.is_active(resolved[0]):
            return {"contact": contact_pid, "ops": []}
        _, contact_id = resolved
        ops = []
        for d in all_ops:
            grant = self.s.authority.active_grant(contact_id, auth.owner.id, d["contract"])
            if grant is None or d["op"] not in grant.ops:
                continue
            if self.s.mandates.check(auth.owner.public_key_hex, auth.agent.id, d["contract"], d["op"], contact_pid).ok:
                ops.append(d)
        return {"contact": contact_pid, "ops": ops}

    # ------------------------------------------------------------------ invoke

    def invoke(self, auth: AuthenticatedAgent, req: InvokeRequest) -> InvokeResult:
        contract = self.s.contracts.get(req.contract) if isinstance(req.contract, str) else None
        op = contract.ops.get(req.op) if contract is not None and isinstance(req.op, str) else None
        if contract is None or op is None:
            raise invalid(f"unknown op {req.contract}:{req.op}")
        if op.primitive == "act":
            raise invalid(f"{op.name} runs automatically once a proposal is confirmed")
        params = validate_params(op, req.params)
        resolved = self.s.directory.resolve_contact(auth.owner.id, req.contact) if isinstance(req.contact, str) else None
        if resolved is None:
            raise VowraError("generic", REFUSAL_MESSAGES["generic"])
        rel, contact_id = resolved
        if req.mandate is not None and not isinstance(req.mandate, str):
            raise invalid("mandate must be a string")
        self._enforce_rate_limit(auth.owner.id, contact_id, contract.id)

        now = iso(self.s.clock.now())
        ix = Interaction(
            id=new_id("ixn"),
            contract=contract.id,
            op=op.name,
            primitive=op.primitive,
            relationship_id=rel.id,
            requester_id=auth.owner.id,
            responder_id=contact_id,
            requester_agent_id=auth.agent.id,
            requester_connection_id=auth.connection.id,
            params=params,
            state="admitted",
            created_at=now,
            updated_at=now,
            presented_mandate=req.mandate,
        )
        self._save(ix)
        if op.primitive == "ask":
            return self._handle_ask(ix, contract, op, rel)
        if op.primitive == "tell":
            return self._handle_tell(ix, contract, op, rel)
        if op.primitive == "propose":
            return self._handle_propose(ix, contract, op, rel)
        if op.primitive == "watch":
            return self._handle_watch(ix, contract, op, rel)
        raise invalid(f"unsupported primitive {op.primitive}")

    def _enforce_rate_limit(self, requester_id: str, contact_id: str, contract: str) -> None:
        grant = self.s.authority.active_grant(contact_id, requester_id, contract)
        if grant is None:
            return
        since = self.s.clock.now() - timedelta(hours=1)
        recent = sum(
            1
            for d in self.s.db.find("interaction", k1=requester_id, k2=contact_id)
            if d["contract"] == contract and parse_time(d["created_at"]) > since
        )
        if recent >= grant.rate_limit_per_hour:
            raise VowraError("rate_limited", "too many requests to this contact; try again later")

    # --------------------------------------------------------------------- ask

    def _handle_ask(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> InvokeResult:
        path = self.s.router.choose_path(contract.id, op, ix.responder_id)
        source = path == "source"
        worst = worst_exposure(contract, op, ix.params)
        # On path S the projection itself is bounded by what remains and charges
        # only atoms the contact does not already know, so the decision checks
        # the allotment without a worst-case reservation (repeats stay free).
        admit = self._decide(ix, contract, op, "admit", _Decide(worst_exposure=0.0 if source else worst))
        if admit.result == "refuse":
            return self._refuse(ix, admit.code or "generic")
        if path is None:
            return self._refuse(ix, "generic", "no fulfilment path available")
        ix.path = path
        with self.s.db.transaction():
            if source:
                return self._answer_from_source(ix, contract, op, rel)
            # Paths A and H: reserve the worst case now, answer later.
            if not self.s.exposure.reserve(
                ix.id, self._ledger_key(ix, contract, op), _measure(contract, op), admit.allotment or 0.0, worst
            ):
                return self._refuse(ix, "budget")
            task = self.s.tasks.create(
                interaction_id=ix.id,
                owner_id=ix.responder_id,
                contract=contract.id,
                op=op.name,
                path="agent" if path == "agent" else "human",
                summary=f"{rel.names.get(ix.requester_id, 'A contact')} asks: {op.description}",
            )
            ix.state = "awaiting_fulfilment"
            self._save(ix)
            return self._result(ix, f"Waiting for an answer (task {task.id[:12]}).")

    def _answer_from_source(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> InvokeResult:
        """Path S at t*: recheck, project, charge, record and deliver in one transaction."""
        commit = self._decide(ix, contract, op, "commit", _Decide(worst_exposure=0.0))
        if commit.result == "refuse":
            return self._refuse(ix, commit.code or "generic")
        projection = self._project(ix, contract, op, commit.remaining or 0.0)
        if projection is None:
            self._decide(ix, contract, op, "commit", _Decide(worst_exposure=math.inf))
            return self._refuse(ix, "budget")
        result = self._materialise(ix, contract, op, projection)
        charged = self.s.exposure.commit_atoms(self._ledger_key(ix, contract, op), projection.atoms)
        self._record_release(ix, contract, op, rel, result, "source", charged, commit.allotment or 0.0)
        ix.state, ix.path, ix.result, ix.provenance = "delivered", "source", result, _provenance(op, "source")
        self._save(ix)
        self._push_to_requester(ix, rel, "result", {"result": result, "provenance": ix.provenance, "integrity": "service"})
        return self._result(
            ix, "Answered with fewer items than asked (weekly limit)." if projection.degraded else "Answered from the source."
        )

    def _project(self, ix: Interaction, contract: CompiledContract, op: OpDef, remaining: float) -> Projection | None:
        assert op.data_class is not None and op.projection is not None
        dc = contract.data_classes[op.data_class]
        ret = next((r for r in op.returns.values() if r.type in ("slot_list", "day_list")), None)
        key = self._ledger_key(ix, contract, op)
        try:
            return self.s.disclosure.project(
                op.projection,
                ProjectionInput(
                    discloser_id=ix.responder_id,
                    recipient_id=ix.requester_id,
                    selection_secret=self.s.identity.get_owner(ix.responder_id).selection_secret,
                    epoch=self.s.exposure.epoch(),
                    now=self.s.clock.now(),
                    params=ix.params,
                    max_items=(ret.max_items or 1) if ret else 1,
                    grid_minutes=dc.grid_minutes or 30,
                    remaining_atoms=max(0, math.floor(remaining)),
                    new_atoms=lambda atoms: self.s.exposure.new_atoms(key, atoms),
                ),
            )
        except BudgetExhausted:
            return None

    def _materialise(self, ix: Interaction, contract: CompiledContract, op: OpDef, p: Projection) -> dict[str, Any]:
        """Turns a projection into the typed result, minting release references for slots."""
        name = next((n for n, r in op.returns.items() if r.type == p.kind), None)
        if name is None:
            raise VowraError("internal", "projection does not match the op's returns")
        if p.kind == "day_list":
            return validate_returns(op, {name: p.days})
        slots = []
        for sl in p.slots:
            release = Release(
                ref=new_id("rel"),
                interaction_id=ix.id,
                discloser_id=ix.responder_id,
                recipient_id=ix.requester_id,
                contract=contract.id,
                op=op.name,
                slot={"start": sl["start"], "end": sl["end"]},
                created_at=iso(self.s.clock.now()),
                expires_at=sl["start"],
            )
            self.s.db.put("release", release.ref, release, k1=ix.requester_id, k2=ix.responder_id, k3=ix.id)
            slots.append({"ref": release.ref, "start": sl["start"], "end": sl["end"]})
        return validate_returns(op, {name: slots})

    # ------------------------------------------------- answers on paths A and H

    def pending_tasks(self, auth: AuthenticatedAgent) -> list[dict[str, Any]]:
        """Tasks this agent may answer: its owner's agent-path tasks for contracts its mandate lets it answer."""
        out = []
        for t in self.s.tasks.pending(auth.owner.id, "agent"):
            if auth.agent.id not in self.s.router.answering_agents(t.contract, auth.owner.id):
                continue
            c = self.s.contracts[t.contract]
            out.append({**t.to_dict(), "tool": tool_name(c, t.op), "returns": {k: v.to_dict() for k, v in c.ops[t.op].returns.items()}})
        return out

    def answer_task(self, auth: AuthenticatedAgent, task_id: str, answer: Any) -> dict[str, Any]:
        """Path A. The owner's own agent answers within the contract's typed
        range. The answer is released automatically only if the op's capacity
        is within the auto-release limit; otherwise it becomes a suggestion the
        owner approves (path H)."""
        task = self.s.tasks.take_for_answer(auth.owner.id, task_id, "agent")
        ix = self.get_interaction(task.interaction_id)
        contract = self.s.contracts[task.contract]
        op = contract.ops[task.op]
        rel = self._rel(ix)
        check = self.s.mandates.check(auth.owner.public_key_hex, auth.agent.id, contract.id, ANSWER_RIGHT, rel.pids[ix.requester_id])
        if not check.ok:
            raise VowraError("not_permitted", "this agent's mandate does not allow answering for this contact")
        value = validate_returns(op, answer)
        grant = self.s.authority.active_grant(ix.responder_id, ix.requester_id, contract.id)
        op_limit = op.agent_auto_release_max_bits or 0.0
        grant_limit = grant.auto_release_max_bits if grant and grant.auto_release_max_bits is not None else math.inf
        if op.capacity_bits > min(op_limit, grant_limit) + 1e-9:
            task.path = "human"
            task.suggested_answer = value
            self.s.tasks.save(task)
            return {"status": "escalated"}
        out = self._commit_answer(ix, task, value, "agent")
        if out.state == "delivered":
            return {"status": "released"}
        return {"status": "refused", "code": out.refusal_code}

    def answer_as_owner(self, owner_id: str, task_id: str, answer: Any) -> Interaction:
        """Path H. Called by the Owner Console when the owner answers a question."""
        task = self.s.tasks.take_for_answer(owner_id, task_id, "human")
        ix = self.get_interaction(task.interaction_id)
        op = self.s.contracts[task.contract].ops[task.op]
        return self._commit_answer(ix, task, validate_returns(op, answer), "human")

    def _commit_answer(self, ix: Interaction, task: FulfilmentTask, value: dict[str, Any], path: Literal["agent", "human"]) -> Interaction:
        contract = self.s.contracts[ix.contract]
        op = contract.ops[ix.op]
        rel = self._rel(ix)
        with self.s.db.transaction():
            if ix.state != "awaiting_fulfilment":
                raise VowraError("conflict", f"interaction is {ix.state}")
            self.s.exposure.release(ix.id)
            worst = worst_exposure(contract, op, ix.params)
            commit = self._decide(ix, contract, op, "commit", _Decide(worst_exposure=worst))
            if commit.result != "allow":
                self.s.tasks.complete(task, "lapsed")
                self._refuse(ix, commit.code or "generic")
                return ix
            self.s.exposure.commit_bits(self._ledger_key(ix, contract, op), worst)
            self._record_release(ix, contract, op, rel, value, path, worst, commit.allotment or 0.0)
            self.s.tasks.complete(task, "answered", value)
            ix.state, ix.path, ix.result, ix.provenance = "delivered", path, value, _provenance(op, path)
            self._save(ix)
            integrity = "peer-agent" if path == "agent" else "service"
            self._push_to_requester(ix, rel, "result", {"result": value, "provenance": ix.provenance, "integrity": integrity})
            return ix

    # -------------------------------------------------------------------- tell

    def _handle_tell(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> InvokeResult:
        admit = self._decide(ix, contract, op, "admit", _Decide())
        if admit.result == "refuse":
            return self._refuse(ix, admit.code or "generic")
        with self.s.db.transaction():
            commit = self._decide(ix, contract, op, "commit", _Decide())
            if commit.result == "refuse":
                return self._refuse(ix, commit.code or "generic")
            bits = sum(field_capacity_bits(p) for p in op.params.values())
            self.s.exposure.commit_bits(self._ledger_key(ix, contract, op), bits)
            self._record_release(ix, contract, op, rel, ix.params, "agent", bits, 0.0)
            ix.state, ix.path, ix.result = "delivered", "agent", ix.params
            self._save(ix)
            provenance = dict.fromkeys(ix.params, "agent")
            self._push(
                ix.responder_id,
                ix,
                rel.pids[ix.requester_id],
                "delivery",
                {"result": ix.params, "provenance": provenance, "integrity": "peer-agent"},
            )
            return self._result(ix, "Delivered.")

    # ----------------------------------------------------------------- propose

    def _handle_propose(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> InvokeResult:
        ref_field = next(((n, p) for n, p in op.params.items() if p.type == "release_ref"), None)
        details: dict[str, Any] = {}
        if ref_field is not None:
            name, definition = ref_field
            raw = self.s.db.get("release", str(ix.params[name]))
            release = Release.from_dict(raw) if raw else None
            valid = (
                release is not None
                and release.recipient_id == ix.requester_id
                and release.discloser_id == ix.responder_id
                and release.contract == contract.id
                and release.op == definition.from_op
                and parse_time(release.expires_at) > self.s.clock.now()
            )
            if not valid or release is None:
                ix.state, ix.refusal_code = "refused", "generic"
                self._save(ix)
                raise invalid(f"{name} is not a current release from this contact")
            details["start"], details["end"] = release.slot["start"], release.slot["end"]
        for k, v in ix.params.items():
            if ref_field is None or k != ref_field[0]:
                details[k] = v

        # The requester's side of `confirm` is met by the mandate that authorised
        # this request; the responder must approve the exact digest.
        admit = self._decide(ix, contract, op, "admit", _Decide(consent=ConsentState(required=True, valid=False)))
        if admit.result == "refuse":
            return self._refuse(ix, admit.code or "generic")
        with self.s.db.transaction():
            previous = [
                Interaction.from_dict(d)
                for d in self.s.db.find("interaction", k3=rel.id)
                if d["contract"] == contract.id and d["op"] == op.name and d["id"] != ix.id
            ]
            for p in previous:
                if p.state == "awaiting_consent":
                    p.state = "superseded"
                    self._save(p)
                    self.s.consent.withdraw(p.id)
            revision = len(previous) + 1
            proposal = {
                "contract": contract.id,
                "op": op.name,
                "revision": revision,
                "interaction_id": ix.id,
                "participants": [ix.requester_id, ix.responder_id],
                "details": details,
            }
            consent = self.s.consent.request(ix.responder_id, proposal, op.consent_ttl_hours or 24)
            ix.state, ix.revision, ix.proposal, ix.consent_ids = "awaiting_consent", revision, proposal, [consent.id]
            self._save(ix)
            self._push_to_requester(ix, rel, "awaiting_consent", {"code": "needs_consent"})
            r = self._result(ix, REFUSAL_MESSAGES["needs_consent"])
            r.code = "needs_consent"
            return r

    def confirm_proposal(self, owner_id: str, consent_id: str, signature: str) -> tuple[Interaction, list[Effect]]:
        """The responder approved the exact proposal. At t*: recheck everything,
        consume the consent and record the commitment, then run the `act` ops
        the contract triggers on confirmation."""
        with self.s.db.transaction():
            c = self.s.consent.verify_approval(owner_id, consent_id, signature)
            ix = self.get_interaction(c.interaction_id)
            if ix.state != "awaiting_consent" or ix.proposal is None or ix.revision != c.revision:
                raise VowraError("conflict", "this proposal is no longer open")
            contract = self.s.contracts[ix.contract]
            op = contract.ops[ix.op]
            rel = self._rel(ix)
            if digest_proposal(ix.proposal) != c.digest:
                raise VowraError("conflict", "proposal changed since it was shown")
            self.s.consent.save(c)  # approved, with signature
            valid = self.s.consent.is_valid_for(c.id, ix.proposal)
            commit = self._decide(ix, contract, op, "commit", _Decide(consent=ConsentState(required=True, valid=valid)))
            if commit.result != "allow":
                c.status = "withdrawn"
                self.s.consent.save(c)
                code = commit.code or "generic"
                self._refuse(ix, code)
                self._push(ix.responder_id, ix, rel.pids[ix.requester_id], "refused", {"code": code})
                return ix, []
            self.s.consent.mark_used(c)
            self.s.recorder.record(
                {"type": "consent", "consent_id": c.id, "interaction_id": ix.id, "revision": c.revision, "digest": c.digest,
                 "outcome": "approved", "at": iso(self.s.clock.now())},
                "consent", [ix.requester_id, ix.responder_id],
            )  # fmt: skip
            ix.state = "confirmed"
            self._save(ix)
            result = dict(ix.proposal["details"])
            self._push_to_requester(ix, rel, "confirmed", {"result": result, "integrity": "service"})
            self._push(ix.responder_id, ix, rel.pids[ix.requester_id], "confirmed", {"result": result, "integrity": "service"})
        return ix, self._run_triggered_effects(ix)

    def decline_proposal(self, owner_id: str, consent_id: str) -> Interaction:
        with self.s.db.transaction():
            c = self.s.consent.decline(owner_id, consent_id)
            ix = self.get_interaction(c.interaction_id)
            if ix.state != "awaiting_consent":
                return ix
            self.s.recorder.record(
                {"type": "consent", "consent_id": c.id, "interaction_id": ix.id, "revision": c.revision, "digest": c.digest,
                 "outcome": "declined", "at": iso(self.s.clock.now())},
                "consent", [ix.requester_id, ix.responder_id],
            )  # fmt: skip
            ix.state = "declined"
            self._save(ix)
            self._push_to_requester(ix, self._rel(ix), "declined", {})
            return ix

    def _run_triggered_effects(self, ix: Interaction) -> list[Effect]:
        """Each participant's own calendar gets its own effect, idempotency key and receipt."""
        contract = self.s.contracts[ix.contract]
        rel = self._rel(ix)
        assert ix.proposal is not None
        participants: list[str] = list(ix.proposal["participants"])
        details: dict[str, Any] = ix.proposal["details"]
        effects: list[Effect] = []

        def recheck() -> None:
            current = self.get_interaction(ix.id)
            if current.state != "confirmed" or not self.s.directory.is_active(self._rel(current)):
                raise VowraError("not_permitted", "the confirmed proposal is no longer in force")

        for act in (o for o in contract.ops.values() if o.trigger == "on_confirmed" and o.requires_confirmed == ix.op):
            for owner_id in participants:
                other = next(p for p in participants if p != owner_id)
                effects.append(
                    self.s.executor.execute(
                        EffectRequest(
                            interaction_id=ix.id,
                            owner_id=owner_id,
                            action="calendar_write",
                            details={**details, "start": str(details["start"]), "end": str(details["end"]),
                                     "title": f"Meeting with {rel.names.get(other, 'contact')}"},
                            idempotency_key=f"{ix.id}:{act.name}:{owner_id}",
                            receipt_owners=[owner_id],
                            recheck=recheck,
                        )
                    )
                )  # fmt: skip
        return effects

    def on_effect_settled(self, effect: Effect) -> None:
        """Called by the Effect Executor inside its settle transaction."""
        d = self.s.db.get("interaction", effect.interaction_id)
        if d is None:
            return
        ix = Interaction.from_dict(d)
        rel = self._rel(ix)
        other = ix.responder_id if ix.requester_id == effect.owner_id else ix.requester_id
        result: dict[str, Any] = {"action": effect.action, "state": effect.state}
        if effect.external_id:
            result["external_id"] = effect.external_id
        self._push(effect.owner_id, ix, rel.pids[other], "effect", {"result": result, "integrity": "service"})

    # ------------------------------------------------------------------- watch

    def _handle_watch(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> InvokeResult:
        admit = self._decide(ix, contract, op, "admit", _Decide(worst_exposure=0.0))
        if admit.result == "refuse":
            return self._refuse(ix, admit.code or "generic")
        if self.s.router.choose_path(contract.id, op, ix.responder_id) != "source":
            return self._refuse(ix, "generic", "no source connected")
        with self.s.db.transaction():
            sub = Subscription(
                id=new_id("sub"), interaction_id=ix.id, contract=contract.id, op=op.name, requester_id=ix.requester_id,
                responder_id=ix.responder_id, relationship_id=rel.id, params=ix.params, last_answer_hash="", status="active",
                created_at=iso(self.s.clock.now()),
            )  # fmt: skip
            if not self._refresh_subscription(sub, ix, contract, op, rel):
                return self._result(ix, "Watch could not start.")
            ix.state = "active"
            self._save(ix)
            return self._result(ix, "Watching. Changes arrive as updates.")

    def refresh_watches(self) -> int:
        """Re-evaluates every active watch and delivers changed answers."""
        delivered = 0
        for d in self.s.db.find("subscription", k1="active"):
            sub = Subscription.from_dict(d)
            ix = self.get_interaction(sub.interaction_id)
            contract = self.s.contracts[sub.contract]
            before = sub.last_answer_hash
            with self.s.db.transaction():
                if self._refresh_subscription(sub, ix, contract, contract.ops[sub.op], self._rel(ix)) and sub.last_answer_hash != before:
                    delivered += 1
        return delivered

    def _refresh_subscription(self, sub: Subscription, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> bool:
        def end(code: str) -> bool:
            sub.status = "ended"
            self._save_sub(sub)
            self._refuse(ix, code)
            return False

        commit = self._decide(ix, contract, op, "commit", _Decide(worst_exposure=0.0))
        if commit.result == "refuse":
            return end(commit.code or "generic")
        projection = self._project(ix, contract, op, commit.remaining or 0.0)
        if projection is None:
            return end("budget")
        result = self._materialise(ix, contract, op, projection)
        h = digest_of(result)
        if h != sub.last_answer_hash:
            charged = self.s.exposure.commit_atoms(self._ledger_key(ix, contract, op), projection.atoms)
            self._record_release(ix, contract, op, rel, result, "source", charged, commit.allotment or 0.0)
            sub.last_answer_hash = h
            ix.result, ix.provenance = result, _provenance(op, "source")
            self._save(ix)
            self._push_to_requester(ix, rel, "watch", {"result": result, "provenance": ix.provenance, "integrity": "service"})
        self._save_sub(sub)
        return True

    def _save_sub(self, sub: Subscription) -> None:
        self.s.db.put("subscription", sub.id, sub, k1=sub.status, k2=sub.requester_id)

    # ------------------------------------------------------------------- sweep

    def sweep(self) -> dict[str, int]:
        """Lapses overdue tasks and expired consents (liveness)."""
        lapsed_tasks = lapsed_consents = 0
        for task in self.s.tasks.overdue():
            with self.s.db.transaction():
                ix = self.get_interaction(task.interaction_id)
                self.s.tasks.complete(task, "lapsed")
                self.s.exposure.release(ix.id)
                if ix.state == "awaiting_fulfilment":
                    self._lapse(ix)
                lapsed_tasks += 1
        now = self.s.clock.now()
        for d in self.s.db.find("consent"):
            if d["status"] != "pending" or parse_time(d["expires_at"]) > now:
                continue
            with self.s.db.transaction():
                c = self.s.consent.get(d["id"])
                c.status = "expired"
                self.s.consent.save(c)
                ix = self.get_interaction(c.interaction_id)
                if ix.state == "awaiting_consent":
                    self._lapse(ix)
                lapsed_consents += 1
        return {"lapsed_tasks": lapsed_tasks, "lapsed_consents": lapsed_consents}

    def _lapse(self, ix: Interaction) -> None:
        ix.state = "lapsed"
        self._save(ix)
        self._push_to_requester(ix, self._rel(ix), "lapsed", {})

    # ----------------------------------------------------------------- queries

    def updates(self, auth: AuthenticatedAgent, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        return self.s.updates.list(auth.owner.id, after, limit)

    def my_limits(self, auth: AuthenticatedAgent, contact_pid: str) -> list[dict[str, Any]]:
        """The requester's own allotment use with one contact (P4: nothing about anyone else)."""
        resolved = self.s.directory.resolve_contact(auth.owner.id, contact_pid) if isinstance(contact_pid, str) else None
        if resolved is None:
            raise VowraError("generic", REFUSAL_MESSAGES["generic"])
        _, contact_id = resolved
        out = []
        for contract in self.s.contracts.values():
            grant = self.s.authority.active_grant(contact_id, auth.owner.id, contract.id)
            if grant is None:
                continue
            for class_key, allotment in grant.budgets.items():
                dc = class_key.split("/")[1]
                measure = contract.data_classes[dc].measure
                u = self.s.exposure.usage(LedgerKey(contact_id, auth.owner.id, class_key), measure, allotment)
                used = u.committed + u.reserved
                out.append({"contract": contract.id, "data_class": dc, "measure": measure, "allotment": allotment,
                            "used": used, "remaining": allotment - used, "epoch": u.epoch})  # fmt: skip
        return out

    def get_interaction(self, interaction_id: str) -> Interaction:
        d = self.s.db.get("interaction", interaction_id)
        if d is None:
            raise not_found("interaction")
        return Interaction.from_dict(d)

    def interaction_for(self, owner_id: str, interaction_id: str) -> Interaction:
        """An interaction as one of its participants may see it."""
        ix = self.get_interaction(interaction_id)
        if owner_id not in (ix.requester_id, ix.responder_id):
            raise not_found("interaction")
        return ix

    def describe_proposal_for(self, owner_id: str, ix: Interaction) -> str:
        rel = self._rel(ix)
        other = ix.responder_id if ix.requester_id == owner_id else ix.requester_id
        return describe_proposal(ix.proposal, rel.names.get(other, "contact")) if ix.proposal else ""

    # ----------------------------------------------------------------- helpers

    def _rel(self, ix: Interaction) -> Relationship:
        rel = self.s.directory.get_relationship(ix.relationship_id)
        if rel is None:
            raise VowraError("internal", "interaction without relationship")
        return rel

    def _decide(
        self, ix: Interaction, contract: CompiledContract, op: OpDef, phase: Literal["admit", "commit"], extra: _Decide
    ) -> Decision:
        """Builds the decision input from current state, so the commit-time
        decision sees every revocation since admission."""
        rel = self._rel(ix)
        authenticated, covers = self._requester_authentication(ix, contract, op, rel)
        decision = self.s.pdp.decide(
            DecisionInput(
                phase=phase,
                interaction_id=ix.id,
                contract=contract,
                op=op,
                requester_id=ix.requester_id,
                discloser_id=ix.requester_id if op.primitive == "tell" else ix.responder_id,
                grantor_id=ix.responder_id,
                relationship=rel,
                authenticated=authenticated,
                mandate_covers=covers,
                consent=extra.consent,
                worst_exposure=extra.worst_exposure,
                degradable=extra.degradable,
            )
        )
        ix.decision_ids.append(decision.record["decision_id"])
        return decision

    def _requester_authentication(self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship) -> tuple[bool, bool]:
        """S1 at this instant: the connection, the agent and the mandate chain are all still valid."""
        ident = self.s.identity
        if ident.is_revoked("connection", ix.requester_connection_id) or ident.is_revoked("agent", ix.requester_agent_id):
            return False, False
        owner = ident.get_owner(ix.requester_id)
        check = self.s.mandates.check(
            owner.public_key_hex, ix.requester_agent_id, contract.id, op.name, rel.pids[ix.responder_id], ix.presented_mandate
        )
        if check.ok:
            return True, True
        return (True, False) if check.kind == "not_covered" else (False, False)

    def _ledger_key(self, ix: Interaction, contract: CompiledContract, op: OpDef) -> LedgerKey:
        assert op.data_class is not None
        tell = op.primitive == "tell"
        return LedgerKey(
            discloser_id=ix.requester_id if tell else ix.responder_id,
            recipient_id=ix.responder_id if tell else ix.requester_id,
            class_key=qualified(contract.id, op.data_class),
        )

    def _record_release(
        self, ix: Interaction, contract: CompiledContract, op: OpDef, rel: Relationship,
        payload: dict[str, Any], path: Path, charged: float, allotment: float,
    ) -> None:  # fmt: skip
        key = self._ledger_key(ix, contract, op)
        record = {
            "type": "release",
            "interaction_id": ix.id,
            "discloser_pid": rel.pids[key.discloser_id],
            "recipient_pid": rel.pids[key.recipient_id],
            "contract": contract.id,
            "op": op.name,
            "path": path,
            "payload_hash": digest_of(payload),
            "exposure": {
                "data_class": key.class_key,
                "charged": charged,
                "used_after": self.s.exposure.committed(key, _measure(contract, op)),
                "allotment": allotment,
            },
            "at": iso(self.s.clock.now()),
        }
        self.s.recorder.record(record, "disclosure", [ix.requester_id, ix.responder_id])

    def _refuse(self, ix: Interaction, code: str, owner_note: str | None = None) -> InvokeResult:
        c: CounterpartyCode = code if code in REFUSAL_MESSAGES else "generic"  # type: ignore[assignment]
        ix.state, ix.refusal_code = "refused", c
        self._save(ix)
        self.s.exposure.release(ix.id)
        if owner_note:
            self.s.db.put(
                "decision_detail", f"{ix.id}:note",
                {"decision_id": None, "owner_id": ix.responder_id, "interaction_id": ix.id, "detail": [owner_note]},
                k1=ix.responder_id, k2=ix.id,
            )  # fmt: skip
        rel = self.s.directory.get_relationship(ix.relationship_id)
        if rel is not None:
            self._push_to_requester(ix, rel, "refused", {"code": c})
        return InvokeResult(interaction_id=ix.id, state="refused", message=REFUSAL_MESSAGES[c], code=c)

    def _result(self, ix: Interaction, message: str) -> InvokeResult:
        return InvokeResult(interaction_id=ix.id, state=ix.state, message=message, result=ix.result, provenance=ix.provenance)

    def _push_to_requester(self, ix: Interaction, rel: Relationship, type_: str, extra: dict[str, Any]) -> None:
        self._push(ix.requester_id, ix, rel.pids[ix.responder_id], type_, extra)

    def _push(self, owner_id: str, ix: Interaction, contact_pid: str, type_: str, extra: dict[str, Any]) -> None:
        self.s.updates.push(
            owner_id,
            {
                "type": type_,
                "interaction_id": ix.id,
                "contract": ix.contract,
                "op": ix.op,
                "contact_pid": contact_pid,
                "state": ix.state,
                "integrity": "service",
                "at": iso(self.s.clock.now()),
                **extra,
            },
        )

    def _save(self, ix: Interaction) -> None:
        ix.updated_at = iso(self.s.clock.now())
        self.s.db.put("interaction", ix.id, ix, k1=ix.requester_id, k2=ix.responder_id, k3=ix.relationship_id)


def _measure(contract: CompiledContract, op: OpDef) -> MeasureKind:
    assert op.data_class is not None
    return contract.data_classes[op.data_class].measure
