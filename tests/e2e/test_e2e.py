"""End to end: the real `vowra-server` process, a real SQLite file, the demo
CLI as a separate process, an MCP client, and a restart in the middle."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from vowra.crypto.keys import Ed25519KeyPair
from vowra.sdk.client import OwnerClient
from vowra.tlog.checkpoint import Checkpoint

pytestmark = pytest.mark.e2e

ROOT = Path(__file__).resolve().parents[2]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, db_path: Path) -> subprocess.Popen[str]:
    env = {**os.environ, "VOWRA_PORT": str(port), "VOWRA_DB": str(db_path), "VOWRA_MAINTENANCE_SECONDS": "0"}
    proc = subprocess.Popen([sys.executable, "-m", "vowra.cli.server"], cwd=ROOT, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # fmt: skip
    assert proc.stdout is not None
    deadline = time.monotonic() + 20
    out = ""
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        out += line
        if "vowra listening" in line:
            break
        if proc.poll() is not None:
            raise RuntimeError(f"server exited {proc.returncode}: {out}")
    else:
        proc.kill()
        raise RuntimeError(f"server did not start: {out}")
    base = f"http://127.0.0.1:{port}"
    while time.monotonic() < deadline:  # the banner prints just before uvicorn binds
        try:
            if httpx.get(f"{base}/healthz").status_code == 200:
                return proc
        except httpx.TransportError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError("server never became healthy")


def stop(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_demo(args: list[str], env: dict[str, str]) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-m", "vowra.cli.demo", *args], cwd=ROOT, env={**os.environ, **env},
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    return r.returncode, r.stdout + r.stderr


async def call_tools(base: str, token: str, calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    out: list[Any] = []
    async with (
        create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}) as http,
        Client(streamable_http_client(f"{base}/mcp", http_client=http)) as c,
    ):
        for name, args in calls:
            # Arguments may refer to the previous result.
            resolved = {k: (v(out[-1]) if callable(v) else v) for k, v in args.items()}
            r = await c.call_tool(name, resolved)
            assert not r.is_error, r.content[0].text  # type: ignore[union-attr]
            out.append(json.loads(r.content[0].text))  # type: ignore[union-attr]
    return out


@dataclass
class E2E:
    dir: Path
    port: int
    proc: subprocess.Popen[str]
    env: dict[str, str]
    shared: dict[str, Any] = field(default_factory=dict)

    @property
    def base(self) -> str:
        return self.env["VOWRA_URL"]

    @property
    def db(self) -> Path:
        return self.dir / "vowra.db"


@pytest.fixture(scope="module")
def e2e(tmp_path_factory: pytest.TempPathFactory) -> Iterator[E2E]:
    d = tmp_path_factory.mktemp("vowra-e2e")
    port = free_port()
    proc = start_server(port, d / "vowra.db")
    ctx = E2E(d, port, proc, {"VOWRA_URL": f"http://127.0.0.1:{port}", "VOWRA_DEMO_STATE": str(d / "demo.json")})
    yield ctx
    stop(ctx.proc)


def test_runs_the_whole_walkthrough_through_the_demo_cli(e2e: E2E) -> None:
    code, out = run_demo(["run"], e2e.env)
    assert code == 0, out
    for expected in ('"state": "delivered"', '"status": "released"', "Alice proposes a meeting", '"state": "confirmed"'):
        assert expected in out, out
    totals = re.findall(r'"total": (\d+),\s+"valid": (\d+),\s+"consistent": true', out)
    assert len(totals) == 2, out
    assert all(t == v and int(t) > 0 for t, v in totals), "every receipt must verify"
    state_file = Path(e2e.env["VOWRA_DEMO_STATE"])
    assert state_file.stat().st_mode & 0o077 == 0, "demo state holds keys and must be private"


def test_drives_alices_assistant_over_mcp_against_the_process(e2e: E2E) -> None:
    state = json.loads(Path(e2e.env["VOWRA_DEMO_STATE"]).read_text())
    ask = ("meet_ask_availability", {"contact": state["alice"]["sees_bob"], "window_days": 3, "duration_minutes": 30})
    [r] = anyio.run(call_tools, e2e.base, state["alice"]["token"], [ask])
    assert r["state"] == "delivered"
    e2e.shared["checkpoint"] = Checkpoint.from_dict(httpx.get(f"{e2e.base}/v1/log/checkpoint").json())


def test_keeps_all_state_across_a_restart_and_the_log_stays_consistent(e2e: E2E) -> None:
    before: Checkpoint = e2e.shared["checkpoint"]
    stop(e2e.proc)
    e2e.proc = start_server(e2e.port, e2e.db)
    state = json.loads(Path(e2e.env["VOWRA_DEMO_STATE"]).read_text())
    bob = OwnerClient(e2e.base, Ed25519KeyPair.from_seed_hex(state["bob"]["seed"]), state["bob"]["id"])
    events = bob.request("GET", "/v1/owner/calendar/events")
    assert len(events) == 1, "the confirmed meeting survives the restart"
    check = bob.verify_receipts(before)
    assert check["valid"] == check["total"] > 0
    assert check["consistent"] is True
    # The service keys are persisted: the log key did not change.
    assert httpx.get(f"{e2e.base}/v1/service-keys").json()["log"] == before.signatures[0].public_key_hex
    # Connection tokens survive too; the database holds only their hashes.
    raw = e2e.db.read_bytes()
    assert state["alice"]["token"].encode() not in raw


def test_step_by_step_cli_flow_seed_ask_over_mcp_approve_verify(e2e: E2E) -> None:
    env = {**e2e.env, "VOWRA_DEMO_STATE": str(e2e.dir / "seed.json")}
    code, out = run_demo(["seed"], env)
    assert code == 0, out
    assert "claude mcp add --transport http vowra-alice" in out
    s = json.loads(Path(env["VOWRA_DEMO_STATE"]).read_text())
    contact = s["alice"]["sees_bob"]
    avail, proposed = anyio.run(call_tools, e2e.base, s["alice"]["token"], [
        ("meet_ask_availability", {"contact": contact, "window_days": 2, "duration_minutes": 60}),
        ("meet_propose_meeting", {"contact": contact, "slot_ref": lambda prev: prev["result"]["slots"][0]["ref"], "format": "video"}),
    ])  # fmt: skip
    assert avail["state"] == "delivered"
    assert proposed["state"] == "awaiting_consent"
    code, out = run_demo(["approve"], env)
    assert code == 0, out
    assert '"state": "confirmed"' in out
    code, out = run_demo(["receipts"], env)
    assert code == 0 and '"consistent": true' in out, out
    code, out = run_demo(["events"], env)
    assert code == 0 and "Meeting with" in out, out


def test_demo_cli_reports_errors_and_unknown_commands(e2e: E2E) -> None:
    code, out = run_demo(["frobnicate"], e2e.env)
    assert code != 0 and "unknown command" in out
    code, out = run_demo(["consents"], {**e2e.env, "VOWRA_URL": f"http://127.0.0.1:{free_port()}"})
    assert code != 0
