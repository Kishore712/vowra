# Contributing to Vowra

Thanks for helping. Vowra carries messages between AI agents acting for people, so every change is held to one rule: **it must not weaken a security or privacy property** described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development setup

Requires Python 3.12 or 3.13.

```bash
python3.12 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
```

```bash
make lint test
```

Infrastructure changes also need Terraform, tflint and Docker:

```bash
make infra-check
```

## Pull requests

- Keep each pull request focused on one change, with tests. A change to cryptography, the relay's access rules, policy or authentication (`crypto/`, `relay/`, `node/policy.py`, `node/api/`) needs a test that fails without it.
- A change to the wire format updates [spec/PROTOCOL.md](spec/PROTOCOL.md) in the same pull request.
- `ruff check`, `mypy --strict` and the full test suite must pass. CI runs the same `make` targets.
- Never commit real infrastructure values. Use `*.local.tfvars` files, which are git-ignored (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

## Reporting security issues

Please don't open a public issue. Follow [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
