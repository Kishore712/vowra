"""Fulfilment Router. Takes the first path in the
contract's `fulfil` list that is available, so each answer gets the strongest
guarantee on offer: source, then the owner's agent, then the owner."""

from __future__ import annotations

from vowra.authority.mandates import ANSWER_RIGHT
from vowra.authority.registry import MandateRegistry
from vowra.contracts.types import FulfilPath, OpDef
from vowra.fulfilment.disclosure import DisclosureEngine
from vowra.identity.identity import IdentityService


class FulfilmentRouter:
    def __init__(self, identity: IdentityService, mandates: MandateRegistry, disclosure: DisclosureEngine) -> None:
        self.identity = identity
        self.mandates = mandates
        self.disclosure = disclosure

    def choose_path(self, contract: str, op: OpDef, responder_id: str) -> FulfilPath | None:
        for path in op.fulfil:
            if path == "source" and op.projection and self.disclosure.can_answer(op.projection, responder_id):
                return "source"
            if path == "agent" and self.answering_agents(contract, responder_id):
                return "agent"
            if path == "human":
                return "human"
        return None

    def answering_agents(self, contract: str, owner_id: str) -> list[str]:
        """The owner's agents whose mandate lets them answer fulfilment tasks for this contract."""
        out = []
        for a in self.identity.agents_of(owner_id):
            m = self.mandates.active_for(a.id)
            if m is not None and any(c == contract and o == ANSWER_RIGHT for c, o in m.rights):
                out.append(a.id)
        return out
