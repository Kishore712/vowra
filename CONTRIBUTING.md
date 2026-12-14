# Contributing to Vowra

Thanks for helping. Vowra decides what AI agents may do and reveal on behalf of people, so every change is held to one rule: **it must not weaken a security or privacy property** (S1–S9, P1–P8 in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).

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

- Keep each pull request focused on one change, with tests. A change to the decision path (`policy/`, `gateway/`, `exposure/`, `consent/`, `authority/`) needs a test that fails without it.
- New contracts go in `src/vowra/contracts/builtin/` and must compile. The compiler is the CI gate for contracts.
- `ruff check`, `mypy --strict` and the full test suite must pass. CI runs the same `make` targets.
- If you change the diagrams, edit `docs/assets/build_diagrams.py` and run `python docs/assets/build_diagrams.py`. Don't edit the SVGs by hand.
- Never commit real infrastructure values. Use `*.local.tfvars` files, which are git-ignored (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

## Reporting security issues

Please don't open a public issue. Follow [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
