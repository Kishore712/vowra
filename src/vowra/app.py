"""Wires the components of one Vowra service instance."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from vowra.authority.grants import AuthorityStore
from vowra.authority.registry import MandateRegistry
from vowra.consent.consent import ConsentService
from vowra.console.console import OwnerConsole
from vowra.contracts.compiler import load_contract_file, load_contracts_dir
from vowra.contracts.types import CompiledContract
from vowra.directory.directory import Directory
from vowra.executor.executor import EffectExecutor
from vowra.exposure.accountant import ExposureAccountant
from vowra.fulfilment.calendar import CalendarProvider
from vowra.fulfilment.disclosure import DisclosureEngine
from vowra.fulfilment.router import FulfilmentRouter
from vowra.fulfilment.tasks import TaskQueue
from vowra.gateway.gateway import Gateway
from vowra.gateway.updates import UpdateFeed
from vowra.identity.identity import IdentityService
from vowra.model import Effect
from vowra.policy.cedar import PolicyEngine
from vowra.policy.pdp import PolicyDecisionPoint
from vowra.store.db import Db
from vowra.tlog.log import TransparencyLog
from vowra.tlog.receipts import Recorder
from vowra.util.clock import Clock, SystemClock

#: Contracts shipped with the service.
#: Contracts shipped inside the package, so an installed wheel finds them.
DEFAULT_CONTRACTS_DIR = Path(__file__).resolve().parent / "contracts" / "builtin"


@dataclass
class Services:
    db: Db
    clock: Clock
    contracts: dict[str, CompiledContract]
    identity: IdentityService
    directory: Directory
    authority: AuthorityStore
    mandates: MandateRegistry
    engine: PolicyEngine
    exposure: ExposureAccountant
    log: TransparencyLog
    recorder: Recorder
    pdp: PolicyDecisionPoint
    calendar: CalendarProvider
    disclosure: DisclosureEngine
    router: FulfilmentRouter
    tasks: TaskQueue
    consent: ConsentService
    updates: UpdateFeed
    executor: EffectExecutor


@dataclass
class Vowra(Services):
    """One service instance: the shared services plus the Gateway and the Owner Console."""

    gateway: Gateway
    console: OwnerConsole

    def close(self) -> None:
        self.db.close()


def create_vowra(
    db_path: str = ":memory:",
    clock: Clock | None = None,
    contracts_dir: str | Path | None = DEFAULT_CONTRACTS_DIR,
    contract_files: list[str | Path] | None = None,
    log_origin: str = "vowra.local/log",
) -> Vowra:
    clk: Clock = clock or SystemClock()
    contracts: dict[str, CompiledContract] = {}

    def add(c: CompiledContract) -> None:
        if c.id in contracts:
            raise ValueError(f"duplicate contract {c.id}")
        contracts[c.id] = c

    for c in load_contracts_dir(contracts_dir) if contracts_dir else []:
        add(c)
    for f in contract_files or []:
        add(load_contract_file(f))
    if not contracts:
        raise ValueError("no contracts loaded")

    db = Db(db_path)
    identity = IdentityService(db, clk)
    directory = Directory(db, clk, identity)
    authority = AuthorityStore(db, clk, identity, directory, contracts)
    mandates = MandateRegistry(db, clk, identity)
    engine = PolicyEngine(contracts)
    exposure = ExposureAccountant(db, clk)
    log = TransparencyLog(db, identity.service_key("log"), log_origin)
    recorder = Recorder(db, identity, log)
    pdp = PolicyDecisionPoint(db, clk, identity, directory, authority, engine, exposure, recorder)
    calendar = CalendarProvider(db)
    disclosure = DisclosureEngine(calendar)
    router = FulfilmentRouter(identity, mandates, disclosure)
    tasks = TaskQueue(db, clk)
    consent = ConsentService(db, clk, identity)
    updates = UpdateFeed(db)
    gateway_ref: list[Gateway] = []

    def on_settled(e: Effect) -> None:
        if gateway_ref:
            gateway_ref[0].on_effect_settled(e)

    executor = EffectExecutor(db, clk, recorder, calendar, on_settled)
    services = Services(db, clk, contracts, identity, directory, authority, mandates, engine, exposure, log, recorder, pdp,
                        calendar, disclosure, router, tasks, consent, updates, executor)  # fmt: skip
    gateway = Gateway(services)
    gateway_ref.append(gateway)
    return Vowra(**vars(services), gateway=gateway, console=OwnerConsole(services, gateway))
