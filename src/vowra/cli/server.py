"""Runs the Vowra service: `vowra-server` (or `python -m vowra.cli.server`).

Environment: VOWRA_HOST (127.0.0.1), VOWRA_PORT (8787), VOWRA_DB (:memory:),
VOWRA_CONTRACTS (the bundled contracts directory), VOWRA_EXTRA_CONTRACTS
(comma-separated files), VOWRA_MAINTENANCE_SECONDS (30), VOWRA_ALLOWED_HOSTS
(comma-separated; defaults to loopback names when bound to loopback)."""

from __future__ import annotations

import ipaddress
import logging
import os

import uvicorn

from vowra.app import DEFAULT_CONTRACTS_DIR, create_vowra
from vowra.http.server import LOOPBACK_HOSTS, HttpOptions, create_http_app


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    host = os.environ.get("VOWRA_HOST", "127.0.0.1")
    port = int(os.environ.get("VOWRA_PORT", "8787"))
    db_path = os.environ.get("VOWRA_DB", ":memory:")
    contracts_dir = os.environ.get("VOWRA_CONTRACTS", str(DEFAULT_CONTRACTS_DIR))
    extra = [f for f in os.environ.get("VOWRA_EXTRA_CONTRACTS", "").split(",") if f]
    interval = float(os.environ.get("VOWRA_MAINTENANCE_SECONDS", "30"))
    hosts_env = os.environ.get("VOWRA_ALLOWED_HOSTS")
    if hosts_env is not None:
        allowed = tuple(h for h in hosts_env.split(",") if h)
    elif _is_loopback(host):
        allowed = LOOPBACK_HOSTS
    else:
        raise SystemExit("VOWRA_ALLOWED_HOSTS is required when binding to a non-loopback address")

    app = create_vowra(db_path=db_path, contracts_dir=contracts_dir, contract_files=list(extra))
    http = create_http_app(app, HttpOptions(maintenance_interval=interval, allowed_hosts=allowed))
    print(f"vowra listening on http://{host}:{port}", flush=True)
    print(f"  contracts: {', '.join(app.contracts)}", flush=True)
    print(f"  database:  {db_path}", flush=True)
    print(f"  MCP:       http://{host}:{port}/mcp  (Authorization: Bearer <connection token>)", flush=True)
    try:
        uvicorn.run(http, host=host, port=port, log_level="warning", lifespan="on")
    finally:
        app.close()


if __name__ == "__main__":
    main()
