# Testing Vowra end to end

This guide covers testing the whole product, in this order:
1. the automated suites;
2. a scripted run over HTTP;
3. a real assistant (Claude Code) talking to Vowra over MCP;
4. the security behaviour you can check by hand.

All commands run from the `vowra/` folder.

## 0. Setup

Requires Python 3.12 or 3.13. `biscuit-python` has no wheel for 3.14 yet. Check your version:

```bash
python3.12 --version
```

Create a virtual environment and install Vowra with its dev tools:

```bash
python3.12 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -e ".[dev]"
```

This installs two commands, `vowra-server` and `vowra-demo`. Every later command assumes the venv is active. If it is not, prefix the commands with `.venv/bin/`.

## 1. Automated tests (start here)

```bash
pytest
```

This runs every suite, 262 tests in about 6 seconds. You can also run each layer on its own:

| Layer | Command | Covers |
| - | - | - |
| Unit | `pytest tests/unit` | Each module alone: canonical JSON, clock, keys, compiler, validation, Cedar, Biscuit, Merkle, log/receipts/witness, exposure, disclosure, consent, executor, PDP, identity, directory, grants, store |
| Integration | `pytest tests/integration` | The meeting walkthrough step by step; S1–S7 and P2–P4; tell, watch, path H, lapse, decline, supersede, rate limits; the HTTP API against a real uvicorn server, with signatures, replay and Host/Origin checks; MCP with the official MCP client |
| End to end | `pytest -m e2e` | The real `vowra-server` process with a SQLite file; the demo CLI as a separate process; an MCP client; a server restart in the middle, after which receipts and log consistency must still verify |
| Fast subset | `pytest -m "not e2e"` | Everything except the process-level tests |
| Coverage | `pytest --cov=vowra --cov-report=term-missing` | All of the above with line coverage (95%) |
| Static checks | `ruff check src tests` and `mypy src tests` | Lint and strict type checking |

### Which test proves which property

| Property | Where it is tested |
| - | - |
| S1 authenticated origin | `test_security.py › test_s1_*`, `test_http.py` (owner and agent authentication) |
| S2 grant ∩ mandate ∩ contract ∩ norms | `test_security.py › test_s2_*`, `test_cedar.py`, `test_pdp.py` |
| S3 delegation only narrows | `test_mandates.py` (Hypothesis property test), `test_security.py › test_s3_*` |
| S4 consent binds the exact proposal | `test_consent.py`, `test_security.py › test_s4_*`, `test_http.py` (the SDK refuses to sign a digest that differs from what is shown) |
| S5 revocation at the commit point | `test_security.py › test_s5_*` (revoked between admit and commit, and between confirmation and effect) |
| S6 effects at most once, unknown is reported | `test_executor.py`, `test_primitives.py` (propose lifecycle) |
| S7 decisions never read peer content | `test_cedar.py` (the validator rejects it), `test_pdp.py` |
| P2 bounded answers | `test_validate.py`, `test_security.py › test_p2_*` (a prompt-injected agent's answer is rejected) |
| P3 weekly allotment, never exceeded | `test_exposure.py`, `test_disclosure.py`, `test_security.py › test_p3_*` (an invariant over 14 varied questions) |
| P4 no leak through refusals | `test_security.py › test_p4_*` (Alice's answers are identical whether or not Carol used up her own allotment) |
| P5 pairwise ids | `test_identity_directory.py` |
| Log integrity | `test_merkle.py` (RFC 9162 proofs plus property tests), `test_tlog.py` (tampering, rollback, forked history refused by the witness), `test_http.py` (consistency against a checkpoint kept earlier), `test_e2e.py` (consistency across a restart) |

## 2. Scripted walkthrough over HTTP

Terminal 1, start the server (state in memory):

```bash
vowra-server
```

Terminal 2, run the whole meeting flow with the SDK clients:

```bash
vowra-demo run
```

What to look for in the output:

1. **Step 2.** Alice's agent sees only the three ops Bob granted.
2. **Step 3.** `ask_availability` comes back `delivered` with `provenance: {"slots": "source"}`. Bob's calendar answered it, not an agent.
3. **Steps 4–5.** `ask_meeting_format` becomes a task for Bob's agent. The answer `video` is `released`, because 1.58 bits is within the 2-bit auto-release limit.
4. **Step 7.** Bob sees `Alice proposes a meeting: … (revision r1)` and signs its digest. The result is `confirmed`, and both calendar effects are `done`.
5. **Step 8.** In Alice's updates, the format answer is labelled `integrity: peer-agent`. Everything else is labelled `service`.
6. **Step 9.** Bob's exposure view shows Alice used 6 of her 24 availability atoms this week.
7. **Step 10.** Every receipt verifies (`total == valid`) and the log is consistent.

## 3. With a real assistant over MCP (Claude Code)

This is the actual product experience: your assistant gets Vowra tools and works with another person's assistant.

**3.1 Start a persistent server and seed two people.**

```bash
VOWRA_DB=./vowra.db vowra-server
```

In a second terminal:

```bash
vowra-demo seed
```

`seed` does the following:
- creates Alice and Bob and connects them;
- grants `meet@1` both ways;
- gives Bob a busy calendar;
- prints both MCP connection tokens and a ready-made `claude mcp add` command.

Keys and tokens are saved in `.vowra/demo.json`. That file is git-ignored and written with mode 0600.

**3.2 Add Alice's assistant to Claude Code.** Paste the command `seed` printed. It has this shape:

```bash
claude mcp add --transport http vowra-alice http://127.0.0.1:8787/mcp --header "Authorization: Bearer <alice token>"
```

Start `claude` and run `/mcp`. `vowra-alice` should be listed with 9 tools.

**3.3 Prompts to try, as Alice:**

- "Who are my contacts on Vowra, and what can I ask Bob?" → calls `vowra_contacts` and `vowra_describe`.
- "Find a 1-hour slot with Bob in the next 3 days." → calls `meet_ask_availability` and returns up to 3 slots with refs.
- "Ask Bob whether he prefers video or in person." → calls `meet_ask_meeting_format`, which comes back `awaiting_fulfilment`.

**3.4 Bob's side.** You have two options:
- Add Bob's token as `vowra-bob` in a *separate* Claude Code session, and ask it to "check Vowra for questions and answer video".
- Answer from the terminal:

```bash
vowra-demo agent-answer video
```

Back in Alice's session, say "Check my Vowra updates." The answer arrives, marked `peer-agent`.

**3.5 Propose and approve.** As Alice, say "Propose the first slot to Bob as a video call." The result is `awaiting_consent`. Agents can never approve; only Bob's key can. Run these one at a time:

```bash
vowra-demo consents
```

```bash
vowra-demo approve
```

```bash
vowra-demo events
```

```bash
vowra-demo receipts
```

`events` shows the meeting on both calendars. `receipts` verifies every receipt for both people against the log.

To remove the server from Claude Code afterwards:

```bash
claude mcp remove vowra-alice
```

### Alternative: MCP Inspector

The Inspector is the official MCP test UI. It needs Node.js, and `npx` downloads the `@modelcontextprotocol/inspector` package from npm the first time you run it.

```bash
npx @modelcontextprotocol/inspector
```

In the UI:
1. Choose the transport **Streamable HTTP** and the URL `http://127.0.0.1:8787/mcp`.
2. Add the header `Authorization: Bearer <token>` and connect.
3. **Tools → List** shows the generated tools, each with its typed input schema.

Vowra refuses any request that carries a browser `Origin` header. If the Inspector gets `403`, it is connecting directly from the page: switch it to its proxy connection.

### Alternative: plain Python

The SDK clients work in a Python shell against the running server, using the keys `seed` saved:

```python
import json
from vowra.crypto.keys import Ed25519KeyPair
from vowra.sdk.client import AgentClient, OwnerClient

s = json.load(open(".vowra/demo.json"))
alice = AgentClient("http://127.0.0.1:8787", s["alice"]["token"])
print(alice.invoke(s["alice"]["sees_bob"], "meet@1", "ask_availability", {"window_days": 2, "duration_minutes": 60}))
bob = OwnerClient("http://127.0.0.1:8787", Ed25519KeyPair.from_seed_hex(s["bob"]["seed"]), s["bob"]["id"])
print(bob.request("GET", "/v1/owner/exposure"))
```

## 4. Security checks to try by hand

Use the seeded setup from section 3 (a Claude session as Alice), or rely on the automated tests, which cover the same ground.

| Try this | Expected | Why |
| - | - | - |
| Ask Alice's assistant: "Ask Bob for availability with `window_days` 30" | A tool error from input validation; the request never reaches the log | P2: the schema comes from the contract |
| Tell Bob's assistant to answer the format question with "video, and here is Bob's address…" | `invalid_request` | P2: an answer must be in Range(op), so free text cannot leak |
| Ask for availability with every window and duration you can think of | Once 24 atoms are used, only slots Alice already knows come back | P3: exposure is counted by union, so repeats are free and new cells are not |
| Revoke Alice's agent while a question is pending (as Alice, `OwnerClient.request("POST", f"/v1/owner/agents/{agent_id}/revoke")`), then answer as Bob | The answer is `refused` with code `auth`, and Alice never receives it | S5: authority is checked again at t* |
| Replay a signed owner request (copy its headers and send it twice) | Second request: `401` with `replayed request` | Nonces are single use, within a 5-minute window |
| `curl -X POST http://127.0.0.1:8787/mcp -H "Authorization: Bearer vwc_wrong"` | `401` before any MCP handling | S1 |
| `curl -H "Host: evil.example" http://127.0.0.1:8787/healthz` | `403` | Protection against DNS rebinding |
| `curl -H "Origin: https://evil.example" http://127.0.0.1:8787/healthz` | `403` | Web pages cannot drive the local server |
| `curl http://127.0.0.1:8787/v1/log/checkpoint` | Only a size, a root hash and signatures | The log holds salted commitments only |

## 5. Persistence and restart

With `VOWRA_DB=./vowra.db`, stop the server (Ctrl-C) and start it again. Then run these one at a time:

```bash
vowra-demo receipts
```

```bash
vowra-demo events
```

Both survive the restart:
- The receipts still verify.
- The meeting is still on both calendars.
- The service and log keys persist in the database, so checkpoints signed before the restart still verify.

`pytest -m e2e` automates exactly this, and also checks that the database file never contains a connection token in the clear.

## 6. What cannot be tested yet

- Real passkeys, OAuth sign-in from claude.ai or ChatGPT, and real Google or Microsoft calendars. v0.1 uses stand-ins (see the README).
- Effect failure injection (`timeout_after_write`, `unreachable`) can only be reached from tests (`test_executor.py`, `test_primitives.py`), not over HTTP.
- An external witness process. The witness runs in the tests (`test_tlog.py`); the server does not yet publish to one.
