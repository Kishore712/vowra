"""Effect Executor.

Two phases plus reconciliation: (1) recheck and record intent in one
transaction, (2) call the external API with an idempotency key, (3) on any
error read the outcome back. Unknown outcomes are reported, never retried
blindly (S6)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from vowra.fulfilment.calendar import CalendarWriter
from vowra.model import Effect
from vowra.store.db import Db
from vowra.tlog.receipts import Recorder
from vowra.util.clock import Clock, iso
from vowra.util.errors import VowraError
from vowra.util.ids import new_id

SettledState = Literal["done", "failed", "outcome_unknown"]


@dataclass
class EffectRequest:
    interaction_id: str
    owner_id: str
    action: Literal["calendar_write"]
    details: dict[str, Any]
    idempotency_key: str
    #: Owners who receive the effect receipt.
    receipt_owners: list[str]
    #: Rechecks authority at t*; raises to abort before anything happens.
    recheck: Callable[[], None]


class EffectExecutor:
    def __init__(
        self, db: Db, clock: Clock, recorder: Recorder, calendar: CalendarWriter, on_settled: Callable[[Effect], None] | None = None
    ) -> None:
        self.db = db
        self.clock = clock
        self.recorder = recorder
        self.calendar = calendar
        self.on_settled = on_settled or (lambda _e: None)

    def find(self, idempotency_key: str) -> Effect | None:
        found = self.db.find("effect", k1=idempotency_key)
        return Effect.from_dict(found[0]) if found else None

    def effects_for(self, interaction_id: str) -> list[Effect]:
        return [Effect.from_dict(d) for d in self.db.find("effect", k2=interaction_id)]

    def execute(self, req: EffectRequest) -> Effect:
        with self.db.transaction():
            existing = self.find(req.idempotency_key)
            if existing is not None:
                return existing  # at most once: a repeat returns the first outcome
            req.recheck()
            now = iso(self.clock.now())
            effect = Effect(
                id=new_id("eff"),
                idempotency_key=req.idempotency_key,
                interaction_id=req.interaction_id,
                owner_id=req.owner_id,
                action=req.action,
                details=req.details,
                state="intent",
                created_at=now,
                updated_at=now,
            )
            self._save(effect)
        try:
            external_id = self.calendar.create_event(req.owner_id, req.idempotency_key, req.details)
        except Exception:
            return self.reconcile(effect, req.receipt_owners)
        return self._settle(effect, "done", req.receipt_owners, external_id)

    def reconcile(self, effect: Effect, receipt_owners: list[str]) -> Effect:
        """Reads the outcome back; `outcome_unknown` if it still cannot be determined."""
        try:
            found = self.calendar.find_by_idempotency_key(effect.owner_id, effect.idempotency_key)
        except Exception:
            return self._settle(effect, "outcome_unknown", receipt_owners)
        return self._settle(effect, "done", receipt_owners, found) if found else self._settle(effect, "failed", receipt_owners)

    def reconcile_unknown(self, receipt_owners_of: Callable[[Effect], list[str]]) -> list[Effect]:
        """Re-reads effects whose outcome was unknown. Never re-sends them."""
        unknown = [Effect.from_dict(d) for d in self.db.find("effect", k3="outcome_unknown")]
        return [self.reconcile(e, receipt_owners_of(e)) for e in unknown]

    def _settle(self, effect: Effect, state: SettledState, receipt_owners: list[str], external_id: str | None = None) -> Effect:
        if state not in ("done", "failed", "outcome_unknown"):
            raise VowraError("internal", "cannot settle to intent")
        with self.db.transaction():
            effect.state = state
            effect.updated_at = iso(self.clock.now())
            if external_id:
                effect.external_id = external_id
            self._save(effect)
            self.recorder.record(
                {
                    "type": "effect",
                    "effect_id": effect.id,
                    "component": "executor",
                    "interaction_id": effect.interaction_id,
                    "owner_id": effect.owner_id,
                    "action": effect.action,
                    "state": state,
                    "idempotency_key": effect.idempotency_key,
                    "at": effect.updated_at,
                },
                "executor",
                receipt_owners,
            )
            self.on_settled(effect)
        return effect

    def _save(self, e: Effect) -> None:
        self.db.put("effect", e.id, e, k1=e.idempotency_key, k2=e.interaction_id, k3=e.state)
