"""`python -m vowra.cli.dev`: a relay and two nodes from source, for trying
Vowra on one machine. Data goes to ./.vowra-dev; Ctrl-C stops everything."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> None:
    root = Path(os.environ.get("VOWRA_DEV_DIR", ".vowra-dev")).resolve()
    root.mkdir(exist_ok=True)
    base = {**os.environ, "VOWRA_LOG_LEVEL": os.environ.get("VOWRA_LOG_LEVEL", "warning")}
    roles = [
        ("relay", "relay_main", {"VOWRA_PORT": "8790", "VOWRA_PUBLIC_URL": "http://localhost:8790", "VOWRA_RELAY_DB": str(root / "relay.db")}),
        (
            "node A",
            "node_main",
            {"VOWRA_PORT": "8791", "VOWRA_PUBLIC_URL": "http://localhost:8791", "VOWRA_DATA_DIR": str(root / "node-a"), "VOWRA_POW_BITS": "14"},
        ),
        (
            "node B",
            "node_main",
            {"VOWRA_PORT": "8792", "VOWRA_PUBLIC_URL": "http://localhost:8792", "VOWRA_DATA_DIR": str(root / "node-b"), "VOWRA_POW_BITS": "14"},
        ),
    ]
    procs = []
    for name, fn, env in roles:
        procs.append(subprocess.Popen([sys.executable, "-c", f"from vowra.cli.servers import {fn}; {fn}()"], env={**base, **env}))  # noqa: S603 - fixed arguments
        print(f"{name:7} {env['VOWRA_PUBLIC_URL']}", file=sys.stderr)
        time.sleep(0.5)
    print("consoles: http://localhost:8791/console/  http://localhost:8792/console/   (Ctrl-C to stop)", file=sys.stderr)
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.send_signal(signal.SIGTERM)
        for p in procs:
            p.wait(10)


if __name__ == "__main__":
    main()
