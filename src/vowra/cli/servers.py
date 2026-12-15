"""`vowra-relay` and `vowra-node`: run the two server roles."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import uvicorn


def _env(name: str, default: str | None = None) -> str | None:
    v = os.environ.get(name)
    return v if v not in (None, "") else default


def relay_main() -> None:
    from vowra.relay.app import create_relay_app
    from vowra.relay.store import RelayStore

    bind, port = _env("VOWRA_BIND", "127.0.0.1"), int(_env("VOWRA_PORT", "8790") or 8790)
    public = _env("VOWRA_PUBLIC_URL", f"http://localhost:{port}") or ""
    host = urlparse(public).netloc
    app = create_relay_app(RelayStore(_env("VOWRA_RELAY_DB", ":memory:") or ":memory:"), host=host, public_url=public.rstrip("/"))
    print(f"vowra relay for {host} listening on {bind}:{port}", file=sys.stderr)
    uvicorn.run(app, host=bind or "127.0.0.1", port=port, proxy_headers=True, log_level=_env("VOWRA_LOG_LEVEL", "info") or "info")


def build_node() -> tuple[object, int, str]:
    from vowra.attestation import GcpConfidentialSpaceAttestor
    from vowra.node.api.app import create_node_app
    from vowra.node.core import Node, NodeConfig
    from vowra.node.keystore import ConfidentialSpaceKmsKeyProvider, EnvKeyProvider, FileKeyProvider, KeyProvider, Sealer
    from vowra.node.store import Store

    bind, port = _env("VOWRA_BIND", "127.0.0.1") or "127.0.0.1", int(_env("VOWRA_PORT", "8791") or 8791)
    base_url = _env("VOWRA_PUBLIC_URL", f"http://localhost:{port}") or ""
    relay_url = _env("VOWRA_RELAY_URL", "http://localhost:8790") or ""
    data_dir = Path(_env("VOWRA_DATA_DIR", ".vowra/node") or ".vowra/node")
    provider: KeyProvider
    if _env("VOWRA_KMS_KEY"):  # Confidential Space: the key is released only to the attested image
        provider = ConfidentialSpaceKmsKeyProvider(
            kms_key=_env("VOWRA_KMS_KEY") or "", wip_provider=_env("VOWRA_WIP_PROVIDER") or "", wrapped_path=data_dir / "master.key.wrapped"
        )
    elif _env("VOWRA_MASTER_KEY"):
        provider = EnvKeyProvider()
    else:
        provider = FileKeyProvider(data_dir / "master.key")
    rules_file = _env("VOWRA_NODE_RULES")
    rules = json.loads(Path(rules_file).read_text()) if rules_file else []
    config = NodeConfig(
        base_url=base_url,
        relay_url=relay_url,
        signup=_env("VOWRA_SIGNUP", "open") or "open",
        pow_bits=int(_env("VOWRA_POW_BITS", "16") or 16),
        node_rules=rules,
    )
    data_dir.mkdir(parents=True, exist_ok=True)
    db = _env("VOWRA_NODE_DB", str(data_dir / "node.db")) or ":memory:"
    node = Node(Store(db), Sealer(provider), config)
    if _env("VOWRA_ATTESTATION") == "gcp":
        node.attestor = GcpConfidentialSpaceAttestor(audience=_env("VOWRA_ATTESTATION_AUDIENCE", "vowra") or "vowra")
    allowed = [h.strip() for h in (_env("VOWRA_ALLOWED_HOSTS") or "").split(",") if h.strip()] or None
    app = create_node_app(node, allowed_hosts=allowed, poll_seconds=float(_env("VOWRA_POLL_SECONDS", "2") or 2))
    return app, port, bind


def node_main() -> None:
    app, port, bind = build_node()
    print(f"vowra node listening on {bind}:{port}", file=sys.stderr)
    uvicorn.run(app, host=bind, port=port, proxy_headers=True, log_level=_env("VOWRA_LOG_LEVEL", "info") or "info")  # type: ignore[arg-type]
