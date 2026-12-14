"""Exposure Accountant.

Measures are monotone and subadditive, so a running total is always a safe
upper bound. `atoms` counts the distinct protected cells a contact can
determine (a set union); `bits` sums worst-case log2 |Range| per answer.
Budgets are per-contact allotments, never a shared pool, so a refusal reveals
nothing about other contacts (P4)."""

from __future__ import annotations

from dataclasses import dataclass

from vowra.contracts.types import MeasureKind
from vowra.store.db import Db
from vowra.util.clock import Clock, iso_week


@dataclass(frozen=True)
class LedgerKey:
    discloser_id: str
    recipient_id: str
    #: Contract-qualified data class.
    class_key: str


@dataclass(frozen=True)
class Usage:
    committed: float
    reserved: float
    allotment: float
    epoch: str


@dataclass(frozen=True)
class LedgerRow:
    recipient_id: str
    class_key: str
    committed: float
    measure: MeasureKind


class ExposureAccountant:
    def __init__(self, db: Db, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    def epoch(self) -> str:
        return iso_week(self.clock.now())

    def committed(self, key: LedgerKey, measure: MeasureKind, epoch: str | None = None) -> float:
        ep = epoch or self.epoch()
        args = (key.discloser_id, key.recipient_id, key.class_key, ep)
        if measure == "atoms":
            row = self.db.fetchone(
                "SELECT COUNT(*) AS n FROM exposure_atoms WHERE owner_id = ? AND counterparty_id = ? AND data_class = ? AND epoch = ?", args
            )
            return float(row["n"]) if row else 0.0
        row = self.db.fetchone(
            "SELECT bits FROM exposure_bits WHERE owner_id = ? AND counterparty_id = ? AND data_class = ? AND epoch = ?", args
        )
        return float(row["bits"]) if row else 0.0

    def reserved(self, key: LedgerKey, epoch: str | None = None, exclude_interaction: str | None = None) -> float:
        ep = epoch or self.epoch()
        rows = self.db.find("reservation", k1=key.discloser_id, k2=key.recipient_id, k3=key.class_key)
        return sum(float(r["amount"]) for r in rows if r["epoch"] == ep and r["interaction_id"] != exclude_interaction)

    def usage(self, key: LedgerKey, measure: MeasureKind, allotment: float) -> Usage:
        ep = self.epoch()
        return Usage(self.committed(key, measure, ep), self.reserved(key, ep), allotment, ep)

    def remaining(self, key: LedgerKey, measure: MeasureKind, allotment: float, exclude_interaction: str | None = None) -> float:
        """Room left for this contact, counting other in-flight reservations."""
        ep = self.epoch()
        return allotment - self.committed(key, measure, ep) - self.reserved(key, ep, exclude_interaction)

    def reserve(self, interaction_id: str, key: LedgerKey, measure: MeasureKind, allotment: float, amount: float) -> bool:
        """Reserves the worst case for an in-flight answer. False if it does not fit."""
        if amount > self.remaining(key, measure, allotment, interaction_id) + 1e-9:
            return False
        self.db.put(
            "reservation",
            interaction_id,
            {
                "interaction_id": interaction_id,
                "discloser_id": key.discloser_id,
                "recipient_id": key.recipient_id,
                "class_key": key.class_key,
                "epoch": self.epoch(),
                "amount": amount,
            },
            k1=key.discloser_id,
            k2=key.recipient_id,
            k3=key.class_key,
        )
        return True

    def release(self, interaction_id: str) -> None:
        self.db.delete("reservation", interaction_id)

    def commit_atoms(self, key: LedgerKey, atoms: list[str]) -> int:
        """Commits revealed atoms; returns how many were new (repeats cost nothing)."""
        ep = self.epoch()
        added = 0
        for a in dict.fromkeys(atoms):
            cur = self.db.execute(
                "INSERT OR IGNORE INTO exposure_atoms (owner_id, counterparty_id, data_class, epoch, atom) VALUES (?, ?, ?, ?, ?)",
                (key.discloser_id, key.recipient_id, key.class_key, ep, a),
            )
            added += cur.rowcount
        return added

    def new_atoms(self, key: LedgerKey, atoms: list[str]) -> list[str]:
        """The atoms in `atoms` the contact does not already know."""
        ep = self.epoch()
        known = {
            r["atom"]
            for r in self.db.fetchall(
                "SELECT atom FROM exposure_atoms WHERE owner_id = ? AND counterparty_id = ? AND data_class = ? AND epoch = ?",
                (key.discloser_id, key.recipient_id, key.class_key, ep),
            )
        }
        return [a for a in dict.fromkeys(atoms) if a not in known]

    def commit_bits(self, key: LedgerKey, bits: float) -> None:
        self.db.execute(
            """INSERT INTO exposure_bits (owner_id, counterparty_id, data_class, epoch, bits) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (owner_id, counterparty_id, data_class, epoch) DO UPDATE SET bits = bits + excluded.bits""",
            (key.discloser_id, key.recipient_id, key.class_key, self.epoch(), bits),
        )

    def ledger_of(self, discloser_id: str) -> list[LedgerRow]:
        """Every ledger row for an owner as discloser in this epoch (the exposure view)."""
        ep = self.epoch()
        atoms = self.db.fetchall(
            "SELECT counterparty_id AS r, data_class AS c, COUNT(*) AS n FROM exposure_atoms"
            " WHERE owner_id = ? AND epoch = ? GROUP BY counterparty_id, data_class",
            (discloser_id, ep),
        )
        bits = self.db.fetchall(
            "SELECT counterparty_id AS r, data_class AS c, bits AS n FROM exposure_bits WHERE owner_id = ? AND epoch = ?",
            (discloser_id, ep),
        )
        return [LedgerRow(r["r"], r["c"], float(r["n"]), "atoms") for r in atoms] + [
            LedgerRow(r["r"], r["c"], float(r["n"]), "bits") for r in bits
        ]
