"""A real Vowra server on a random loopback port, shared by the HTTP and MCP
tests of one module."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

import httpx
import pytest
import uvicorn

from tests.helpers import CONTRACTS_DIR
from vowra.app import Vowra, create_vowra
from vowra.http.server import HttpOptions, create_http_app


@dataclass
class LiveServer:
    app: Vowra
    base: str


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live() -> Iterator[LiveServer]:
    app = create_vowra(contracts_dir=CONTRACTS_DIR)
    port = free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            create_http_app(app, HttpOptions(maintenance_interval=0)), host="127.0.0.1", port=port, log_level="warning", lifespan="on"
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10
    while True:
        try:
            if httpx.get(f"{base}/healthz").status_code == 200:
                break
        except httpx.TransportError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError("server did not start")
        time.sleep(0.05)
    yield LiveServer(app, base)
    server.should_exit = True
    thread.join(10)
    app.close()
