"""Agent Task Queue and the owner's question list.
A task holds a typed question for the owner's own agent (path A) or for the
owner (path H). Its summary is built only from typed fields."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Literal

from vowra.model import FulfilmentTask
from vowra.store.db import Db
from vowra.util.clock import Clock, iso, parse_time
from vowra.util.errors import VowraError, not_found
from vowra.util.ids import new_id

DEFAULT_TASK_TTL_HOURS = 24.0
TaskPath = Literal["agent", "human"]


class TaskQueue:
    def __init__(self, db: Db, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    def create(
        self,
        *,
        interaction_id: str,
        owner_id: str,
        contract: str,
        op: str,
        path: TaskPath,
        summary: str,
        ttl_hours: float = DEFAULT_TASK_TTL_HOURS,
    ) -> FulfilmentTask:
        now = self.clock.now()
        task = FulfilmentTask(
            id=new_id("tsk"),
            interaction_id=interaction_id,
            owner_id=owner_id,
            contract=contract,
            op=op,
            path=path,
            summary=summary,
            status="pending",
            deadline=iso(now + timedelta(hours=ttl_hours)),
            created_at=iso(now),
        )
        self.save(task)
        return task

    def get(self, task_id: str) -> FulfilmentTask:
        d = self.db.get("task", task_id)
        if d is None:
            raise not_found("task")
        return FulfilmentTask.from_dict(d)

    def pending(self, owner_id: str, path: TaskPath) -> list[FulfilmentTask]:
        return [
            t
            for t in (FulfilmentTask.from_dict(d) for d in self.db.find("task", k1=owner_id, k2="pending"))
            if t.path == path and not self.is_overdue(t)
        ]

    def overdue(self) -> list[FulfilmentTask]:
        """Tasks past their deadline, for the lapse sweep."""
        return [t for t in (FulfilmentTask.from_dict(d) for d in self.db.find("task", k2="pending")) if self.is_overdue(t)]

    def for_interaction(self, interaction_id: str) -> list[FulfilmentTask]:
        return [FulfilmentTask.from_dict(d) for d in self.db.find("task", k3=interaction_id)]

    def is_overdue(self, t: FulfilmentTask) -> bool:
        return parse_time(t.deadline) <= self.clock.now()

    def take_for_answer(self, owner_id: str, task_id: str, path: TaskPath) -> FulfilmentTask:
        t = self.get(task_id)
        if t.owner_id != owner_id or t.path != path:
            raise not_found("task")
        if t.status != "pending":
            raise VowraError("conflict", f"task is {t.status}")
        if self.is_overdue(t):
            raise VowraError("lapsed", "task deadline passed")
        return t

    def complete(self, t: FulfilmentTask, status: Literal["answered", "lapsed"], answer: dict[str, Any] | None = None) -> None:
        t.status = status
        if answer is not None:
            t.suggested_answer = answer
        self.save(t)

    def save(self, t: FulfilmentTask) -> None:
        self.db.put("task", t.id, t, k1=t.owner_id, k2=t.status, k3=t.interaction_id)
