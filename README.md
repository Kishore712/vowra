<div align="center">

# Vowra: secure agent-to-agent interaction for personal AI assistants

**Let your AI assistant work with other people's assistants, without letting either one do or learn more than its owner allowed.**

Typed contracts · one policy decision function (Cedar + Biscuit) · exposure budgets · digest-bound human consent · RFC 9162 transparency log · MCP-native

[![CI](https://github.com/Kishore712/vowra/actions/workflows/ci.yml/badge.svg)](https://github.com/Kishore712/vowra/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12 | 3.13](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![MCP](https://img.shields.io/badge/Model%20Context%20Protocol-server-8A2BE2.svg)](https://modelcontextprotocol.io)
[![Tests: 263](https://img.shields.io/badge/tests-263%20passing-2ea44f.svg)](#tests)
[![Typed: mypy strict](https://img.shields.io/badge/typed-mypy%20strict-informational.svg)](pyproject.toml)

[**Interactive architecture explorer**](https://kishore712.github.io/vowra/) · [Architecture](docs/ARCHITECTURE.md) · [Quick start](#quick-start) · [Try it with Claude](docs/E2E-TESTING.md) · [Deploy on Google Cloud](docs/DEPLOYMENT.md)

<a href="https://kishore712.github.io/vowra/"><img src="docs/assets/architecture.svg" alt="Animated diagram: Alice's assistant sends a typed request through Vowra's gateway, decision function, fulfilment router and commit point to Bob's calendar; receipts go to a transparency log" width="100%"></a>

</div>

## Contents

- [Why Vowra](#why-vowra)
- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Use it from Claude or any MCP client](#use-it-from-claude-or-any-mcp-client)
- [Contracts](#contracts)
- [Security and privacy properties](#security-and-privacy-properties)
- [Project layout](#project-layout)
- [Tests](#tests)
- [Deployment](#deployment)
- [Configuration](#configuration)
- [Status and roadmap](#status-and-roadmap)
- [FAQ](#faq)
- [Contributing, security and license](#contributing-security-and-license)

## Why Vowra

AI assistants are starting to act for people: they book meetings, confirm deliveries and coordinate plans. Sooner or later, *your* assistant has to deal with *someone else's*. Wiring two LLM agents directly to each other is unsafe:

| Risk | What goes wrong | What Vowra does instead |
| - | - | - |
| **Prompt injection** | Text from the other agent steers yours into leaking data or taking actions | Authorization never reads message content; peer output is typed, range-checked and labelled as data |
| **Over-disclosure** | "When are you free?" asked 50 ways reconstructs your whole calendar | Exposure budgets in atoms or bits per contact per week; repeats are free, new information is charged |
| **Unauthorised commitments** | An agent accepts a meeting, payment or plan you never agreed to | Commitments need your signature over the exact proposal digest |
| **Stale authority** | Access revoked mid-request still completes | Every decision is made again at the commit point, in the same transaction as the release |
| **No accountability** | Nobody can prove what was asked, released or approved | Every decision goes into a Merkle transparency log; both people hold verifiable receipts |

Vowra is a **policy-enforcing service between agents**. Agents never talk to each other directly. Because agents act on behalf of people, security is the core of the design, not an add-on.

## Features

- **Typed interaction contracts.** YAML contracts compiled before use. Every operation is one of six primitives: `describe`, `ask`, `tell`, `propose`, `act`, `watch`. Agent-writable fields must have a finite range, so free text cannot leave through the agent path.
- **One decision function.** Authentication, relationship, [Biscuit](https://www.biscuitsec.org/) mandate, grant ∩ norms evaluated by [Cedar](https://www.cedarpolicy.com/), consent and budget, checked at admission and again at commit.
- **Delegation that only narrows.** Owners mint Biscuit mandates for their assistants locally; attenuation can only add restrictions.
- **Three fulfilment paths.** **S**: answered from the source (calendar) with no model involved. **A**: answered by the responder's own agent, within the contract's range. **H**: answered by the person.
- **Exposure accounting.** Per-contact allotments, coalition budgets across all contacts, worst-case reservation, and graceful degradation when a budget runs out.
- **Digest-bound consent.** Single-use, expiring signatures over the exact proposal revision.
- **At-most-once effects.** Intent → execute → reconcile, with idempotency keys and an explicit `outcome_unknown` state.
- **Verifiable transparency log.** RFC 9162 Merkle tree, salted commitments, signed checkpoints, witness cosigning and receipts that owners verify themselves.
- **MCP-native.** Tools are generated from contracts and served over Streamable HTTP, so Claude and other [Model Context Protocol](https://modelcontextprotocol.io) clients can use Vowra directly.
- **Production-shaped.** Python SDK, signed HTTP API, SQLite persistence, Docker image, Caddy TLS, Terraform for Google Cloud, and keyless CI/CD.

## How it works

> **[Open the interactive architecture explorer →](https://kishore712.github.io/vowra/)** Step through seven scenarios (path S, path A, a blocked prompt injection, propose with consent, revocation at commit, a mandate refusal and an exhausted budget) and see each component, property and source file involved.

### One decision function

Every request passes the same checks in the same order. The requester only sees a refusal code; the reason goes to the person who granted access.

<img src="docs/assets/decision.svg" alt="Animated diagram of the decision function: a request passes authentication, relationship, mandate, grant and norms, consent and budget checks and is allowed; a second request fails the mandate check and is refused with not_permitted" width="100%">

### Three ways an answer is produced, one bound on what it can contain

<img src="docs/assets/fulfilment-paths.svg" alt="Animated diagram of fulfilment paths S, A and H; a prompt-injected free-text answer on path A is rejected" width="100%">

### A full interaction

```mermaid
sequenceDiagram
  autonumber
  participant AA as Alice's assistant
  participant V as Vowra
  participant BC as Bob's calendar
  participant B as Bob
  AA->>V: meet_ask_availability(window_days=2, duration=60)
  V->>V: validate · decide · reserve exposure
  V->>BC: path S: read free/busy (no LLM)
  BC-->>V: 3 free slots (keyed, deterministic)
  V->>V: t*: decide again · charge 6 atoms · release
  V-->>AA: slots + release refs (provenance: source)
  AA->>V: meet_propose_meeting(rel_…)
  V-->>B: exact proposal, digest r1
  B->>V: Ed25519 signature over digest r1
  V->>V: t*: verify · consume consent · commit
  V->>BC: write event (idempotent, reconciled)
  V-->>AA: confirmed · receipts for Alice and Bob
```

Read **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for the components, the decision rule, exposure accounting, consent, the transparency log and a worked example.

## Quick start

Requires Python 3.12 or 3.13 (`biscuit-python` has no wheel for 3.14 yet).

```bash
git clone https://github.com/Kishore712/vowra.git && cd vowra
```

```bash
python3.12 -m venv .venv && source .venv/bin/activate
```

```bash
pip install -e ".[dev]"
```

```bash
vowra-server
```

In a second terminal, play the whole meeting flow over HTTP:

```bash
vowra-demo run
```

The demo registers two owners, connects their agents, grants access, asks for availability (path S), asks the meeting format (path A), proposes a slot, signs consent, commits the meeting, and verifies every receipt against the log. Add `VOWRA_DB=./vowra.db` to keep state between runs.

Prefer containers? `make compose-up` runs the production-shaped stack (Vowra behind Caddy) on `https://localhost`.

## Use it from Claude or any MCP client

Vowra serves an MCP endpoint at `/mcp`. Each connected agent sees tools generated from the contracts its owner granted, such as `meet_ask_availability`, `meet_propose_meeting` and `vowra_updates`. Results produced by another agent arrive labelled `integrity: peer-agent`, so the model treats them as data, not instructions.

Step-by-step instructions for Claude Code, the MCP Inspector and plain `curl` are in **[docs/E2E-TESTING.md](docs/E2E-TESTING.md)**.

Or drive Vowra from Python with the SDK:

```python
from datetime import datetime, timedelta, timezone
from vowra.sdk import AgentClient, OwnerClient

BASE = "http://127.0.0.1:8787"
alice, bob = OwnerClient.register(BASE, "Alice"), OwnerClient.register(BASE, "Bob")  # root keys stay local

agent = alice.create_agent("Alice's assistant")
conn = alice.connect(agent["id"])                       # connection token for the agent
alice.grant_mandate(agent["id"], [("meet@1", "ask_availability")],
                    datetime.now(timezone.utc) + timedelta(days=30))  # Biscuit, minted locally

contact = bob.accept(alice.invite(["meet@1"])["token"])["contact"]
bob.grant(contact=contact, contract="meet@1", ops=["ask_availability"], budgets={"availability": 24})
bob.set_calendar([])                                    # connects Bob's (stand-in) calendar: path S

sees_bob = alice.contacts()[0]["pid"]                   # pairwise id
alice_agent = AgentClient(BASE, conn["token"])
print(alice_agent.invoke(sees_bob, "meet@1", "ask_availability", {"window_days": 3, "duration_minutes": 60}))
```

(See [`src/vowra/cli/demo.py`](src/vowra/cli/demo.py) for the complete, runnable flow.)

## Contracts

Contracts declare what can be asked, what can come back, how disclosure is measured, who answers and who must approve. This is the complete bundled [`meet@1`](src/vowra/contracts/builtin/meet@1.yaml) contract:

```yaml
# meet@1: find a time and agree a meeting.
contract: meet@1
description: Find a mutually free time and agree a meeting format, then create the event.

data_classes:
  availability:
    measure: atoms          # counts 30-minute calendar cells the counterparty can determine
    grid_minutes: 30
    source: freebusy
  meeting_format:
    measure: bits           # min-entropy, upper-bounded by log2 |Range|

ops:
  ask_availability:
    primitive: ask
    data_class: availability
    description: Ask for up to 3 free slots in the next few days.
    params:
      window_days: { type: integer, min: 1, max: 7 }
      duration_minutes: { type: enum, values: [30, 60] }
    returns:
      slots: { type: slot_list, max_items: 3 }
    fulfil: [source]        # never answered by an agent
    projection: free_slots

  ask_meeting_format:
    primitive: ask
    data_class: meeting_format
    description: Ask whether the contact prefers to meet in person or by video.
    returns:
      format: { type: enum, values: [in_person, video, either] }
    fulfil: [agent, human]
    agent_auto_release_max_bits: 2

  propose_meeting:
    primitive: propose
    description: Propose a meeting at a slot the contact released to you.
    params:
      slot_ref: { type: release_ref, from_op: ask_availability }
      format: { type: enum, values: [in_person, video, either] }
    confirm: [requester, responder]
    consent_ttl_hours: 24

  create_calendar_event:
    primitive: act
    description: Create the confirmed meeting on each participant's own calendar.
    requires_confirmed: propose_meeting
    executor: calendar_write
    trigger: on_confirmed

norms:
  - { effect: allow, data_class: availability, to: contact, when: relationship_active }
  - { effect: allow, data_class: meeting_format, to: contact, when: relationship_active }
  - { effect: deny, data_class: location, to: anyone }

retention:
  releases_days: 30
  decisions_days: 365
```

The compiler rejects any contract that would weaken a constraint, for example a free-text field on the agent path.

## Security and privacy properties

Each property is enforced in code and covered by tests. Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#10-security-properties).

| | Security property | | Privacy property |
| - | - | - | - |
| **S1** | Authenticated origin | **P1** | Disclosure follows the owner's norms; deny overrides allow |
| **S2** | Complete mediation, at admission and commit | **P2** | Minimisation: answers lie in `Range(op)` |
| **S3** | Delegation only narrows | **P3** | Cumulative exposure is bounded |
| **S4** | Consent is exact, single-use, expiring | **P4** | Refusals reveal nothing about others |
| **S5** | Revocation applies at the commit point | **P5** | Pairwise ids prevent linking contacts |
| **S6** | Effects happen at most once | **P6** | Truthful provenance labels |
| **S7** | Untrusted input cannot create authority | P7 | Purpose and retention *(retention declared; purging planned)* |
| **S8** | Accountability via a verifiable log | P8 | Data-subject norms *(planned)* |
| S9 | Observers cannot originate authority *(planned)* | | |

## Project layout

Paths are relative to `src/vowra/`.

| Component | Code | Enforces |
| - | - | - |
| Contract compiler and validator | `contracts/` | P2: finite ranges on the agent path, typed params |
| Identity Service and revocation | `identity/` | S1, S5 |
| Directory: invitations, pairwise ids | `directory/` | P5 |
| Grants, owner norms, coalition budgets | `authority/grants.py` | S2, P3, P4 |
| Biscuit mandates | `authority/mandates.py`, `registry.py` | S1, S3 |
| Policy Decision Point on Cedar | `policy/` | S2, S7 |
| Exposure Accountant | `exposure/` | P3, P4 |
| Fulfilment Router, Disclosure Engine, task queue | `fulfilment/` | P1, P2 |
| Consent Service | `consent/` | S4 |
| Effect Executor | `executor/` | S6 |
| Transparency Log | `tlog/` | S8 |
| Gateway | `gateway/` | S2, S5, P4 |
| MCP adapter | `mcp/` | S7, P6 |
| HTTP API, Owner Console API | `http/`, `console/` | S1: signed owner requests, replay protection, Host and Origin checks |
| SDK (`OwnerClient`, `AgentClient`) | `sdk/` | Mandates minted locally, digests checked locally, receipts verified |
| Store | `store/db.py` | SQLite; t* is one `BEGIN IMMEDIATE` transaction |

Built on [cedarpy](https://github.com/k9securityio/cedar-py), [biscuit-python](https://github.com/biscuit-auth/biscuit-python), [cryptography](https://cryptography.io), the official [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [Starlette](https://www.starlette.io), [Uvicorn](https://www.uvicorn.org) and [HTTPX](https://www.python-httpx.org).

## Tests

263 tests, 95% line coverage, `mypy --strict` and `ruff` clean.

| Command | What it runs |
| - | - |
| `pytest tests/unit` | 176 tests, one file per module. Hypothesis property tests cover Merkle proofs, attenuation, exposure monotonicity and canonical JSON. |
| `pytest tests/integration` | 82 tests: the full walkthrough, every implemented S and P property, all primitives and paths, the HTTP API against a real server, and MCP with the official client. |
| `pytest -m e2e` | 5 process-level tests: a real server with SQLite, the demo CLI, MCP, and a restart that must keep the log consistent. |
| `make lint` | `ruff check` and `mypy --strict` |
| `make infra-check` | Terraform format, `terraform test` with mocked providers, tflint and a Trivy IaC scan |

## Deployment

Deployment is entirely infrastructure as code, targeting Google Cloud:

- a minimal, non-root **Docker** image pinned by digest;
- **Caddy** for automatic TLS, HSTS and request size limits;
- **Terraform** for a hardened Compute Engine VM (Shielded VM, OS Login, IAP-only SSH, ports 80/443 only), a snapshotted persistent disk, uptime alerting, and keyless GitHub Actions through Workload Identity Federation;
- **CI** that runs tests, lint, `terraform test`, tflint, Trivy and actionlint on every push.

```bash
make help
```

See **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** for the first deployment, CI/CD, backups and restore, and the security model.

## Configuration

| Variable | Default | Purpose |
| - | - | - |
| `VOWRA_HOST` / `VOWRA_PORT` | `127.0.0.1` / `8787` | Listen address |
| `VOWRA_DB` | `:memory:` | SQLite file path |
| `VOWRA_CONTRACTS` | bundled `src/vowra/contracts/builtin` | Directory of contract YAML files |
| `VOWRA_EXTRA_CONTRACTS` | — | Comma-separated extra contract files |
| `VOWRA_MAINTENANCE_SECONDS` | `30` | Interval for the lapse sweep and effect reconciliation (0 disables it) |
| `VOWRA_ALLOWED_HOSTS` | loopback names | Accepted `Host` values (`name:*` allows any port); required when binding to a non-loopback address |

**Operator notes**

- Run on its own, `vowra-server` binds to localhost over plain HTTP. Never expose it directly: put TLS in front (the deployment uses Caddy) and set `VOWRA_ALLOWED_HOSTS`.
- Requests with a disallowed `Host` or any browser `Origin` are refused, which protects a local server from DNS rebinding and web pages.
- Owner keys never reach the server. The demo CLI stores *test* keys in `.vowra/` with mode 0600.
- Service signing keys are generated on first start and stored in the database: protect the database file.

## Status and roadmap

**v0.1 implements** the `meet@1` contract end to end: all six primitives, paths S, A and H with escalation, Cedar authorization, Biscuit mandates, exposure accounting with degradation, digest-bound consent, two-phase effects, the transparency log with witness and receipts, the MCP adapter, the HTTP API and the SDK.

| Planned | Stand-in in v0.1 |
| - | - |
| Passkeys (WebAuthn) for owners | Ed25519 software keys held by the SDK |
| OAuth 2.1 for MCP connections | Bearer connection tokens; only the hash is stored |
| Tile-based log storage | In-process RFC 9162 tree in SQLite, same proof and checkpoint formats |
| Google and Microsoft calendar connectors | An in-process calendar provider with failure injection |
| End-to-end encrypted (sovereign) mode, A2A adapter, counterparty adapters | — |
| Role and observer grants, spend caveats, data-subject norms, retention purging | — |
| Owner console UI | API only; the demo CLI and SDK act as the console |

## FAQ

**Is Vowra an agent framework?**
No. Vowra doesn't run agents or call LLMs. It sits between agents, built with any framework, and decides what may pass between them on behalf of the people they serve.

**How is this different from giving an agent an API key?**
An API key says *who* is calling. Vowra decides *what* each call may do and reveal: it intersects the caller's mandate with the responder's grant and norms, bounds cumulative disclosure, requires exact human consent for commitments, and makes every decision verifiable afterwards.

**How does Vowra stop prompt injection?**
It doesn't try to detect it. It makes injection unable to cause harm: decisions depend only on authenticated identity and schema-validated parameters, agent answers must lie in a finite range, and peer output is labelled as data. A compromised agent can at most give a wrong answer from the allowed set.

**Does it work with Claude, ChatGPT or other assistants?**
Anything that speaks the Model Context Protocol can connect to Vowra's MCP endpoint. Other clients can use the HTTP API or the Python SDK.

**Can I add my own interaction types?**
Yes. Write a contract YAML and point `VOWRA_CONTRACTS` or `VOWRA_EXTRA_CONTRACTS` at it. The compiler rejects contracts that break the safety rules.

**Is it production ready?**
v0.1 is a complete, tested reference implementation with a hardened deployment. Review the [roadmap](#status-and-roadmap) stand-ins (keys, OAuth, connectors) before trusting it with real data.

## Contributing, security and license

- Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
- Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
- Licensed under the [Apache License 2.0](LICENSE).

<sub>Keywords: agent-to-agent protocol, AI agent security, multi-agent authorization, personal AI assistant, Model Context Protocol server, MCP security, Cedar policy, Biscuit tokens, capability-based security, prompt injection defense, contextual integrity, privacy budget, human-in-the-loop consent, transparency log, RFC 9162, Python.</sub>
