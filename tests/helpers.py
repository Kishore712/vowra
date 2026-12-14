"""Shared test fixtures: a World of owners, agents and relationships driven
through the same service objects the HTTP layer uses."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vowra.app import Vowra, create_vowra
from vowra.authority.mandates import ANSWER_RIGHT, MandateSpec, mint_mandate
from vowra.crypto.keys import Ed25519KeyPair
from vowra.identity.identity import AuthenticatedAgent
from vowra.util.clock import DAY, ManualClock, iso
from vowra.util.errors import VowraError

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR = ROOT / "src" / "vowra" / "contracts" / "builtin"
STATUS_FIXTURE = ROOT / "tests" / "fixtures" / "contracts" / "status@1.yaml"

MEET_RIGHTS: list[tuple[str, str]] = [
    ("meet@1", "ask_availability"),
    ("meet@1", "ask_meeting_format"),
    ("meet@1", "propose_meeting"),
    ("meet@1", ANSWER_RIGHT),
]
MEET_OPS = ["ask_availability", "ask_meeting_format", "propose_meeting"]


@dataclass
class Person:
    owner: dict[str, Any]
    key: Ed25519KeyPair

    @property
    def id(self) -> str:
        return str(self.owner["id"])


@dataclass
class AgentHandle:
    agent_id: str
    connection_token: str
    mandate_id: str
    mandate_token: str
    #: Re-authenticates on every call, like the HTTP layer does per request.
    auth: Callable[[], AuthenticatedAgent]


class World:
    def __init__(self, **opts: Any) -> None:
        self.clock = ManualClock()
        self.app: Vowra = create_vowra(clock=self.clock, contracts_dir=CONTRACTS_DIR, contract_files=[STATUS_FIXTURE], **opts)

    def person(self, name: str) -> Person:
        key = Ed25519KeyPair.generate()
        return Person(self.app.console.register_owner(name, key.public_key_hex), key)

    def agent(self, p: Person, rights: list[tuple[str, str]] | None = None, counterparties: list[str] | None = None,
              label: str = "assistant", expires_in: timedelta = 30 * DAY) -> AgentHandle:  # fmt: skip
        agent = self.app.console.create_agent(p.id, label, "hosted")
        conn = self.app.console.create_connection(p.id, agent["id"])
        token = mint_mandate(
            p.key, MandateSpec(p.id, agent["id"], rights or MEET_RIGHTS, counterparties or ["*"], self.clock.now() + expires_in)
        )
        m = self.app.console.register_mandate(p.id, token)
        return AgentHandle(agent["id"], conn["token"], m["id"], token, lambda: self.app.identity.authenticate_connection(conn["token"]))

    def connect(self, a: Person, b: Person, contracts: list[str] | None = None) -> tuple[str, str]:
        """a invites b; returns (the pid a uses for b, the pid b uses for a)."""
        inv = self.app.console.create_invitation(a.id, contracts or ["meet@1"])
        accepted = self.app.console.accept_invitation(b.id, inv["token"])
        a_sees_b = next(c["pid"] for c in self.app.console.contacts(a.id) if c["relationship_id"] == accepted["relationship_id"])
        return a_sees_b, accepted["contact"]

    def grant_meet(self, grantor: Person, contact: str, availability: float = 24, meeting_format: float = 4,
                   ops: list[str] | None = None, **kw: Any) -> Any:  # fmt: skip
        return self.app.console.grant(
            grantor.id, contact=contact, contract="meet@1", ops=ops or MEET_OPS,
            budgets={"availability": availability, "meeting_format": meeting_format}, **kw,
        )  # fmt: skip

    def approve(self, p: Person, consent_id: str) -> Any:
        c = next(x for x in self.app.console.pending_consents(p.id) if x["id"] == consent_id)
        return self.app.console.approve_consent(p.id, consent_id, p.key.sign(c["signing_message"]))

    def close(self) -> None:
        self.app.close()


def busy_on(clock: ManualClock, ranges: list[tuple[float, float]], day_offset: int = 1) -> list[dict[str, str]]:
    """Busy intervals on the day `day_offset` days after the clock's current UTC day."""
    now = clock.now()
    base = datetime(now.year, now.month, now.day, tzinfo=now.tzinfo) + day_offset * DAY
    return [{"start": iso(base + timedelta(hours=a)), "end": iso(base + timedelta(hours=b))} for a, b in ranges]


@contextmanager
def raises_code(code: str) -> Iterator[pytest.ExceptionInfo[VowraError]]:
    """Expects a VowraError with this code."""
    with pytest.raises(VowraError) as info:
        yield info
    assert info.value.code == code, f"expected {code}, got {info.value.code}: {info.value.message}"
