# Vowra architecture

This document explains how Vowra works: the components, what happens to a request, and the security and privacy properties the code enforces. For a step-by-step animation of the same flows, open the **[interactive architecture explorer](https://kishore712.github.io/vowra/)**.

- [1. The problem](#1-the-problem)
- [2. Core ideas](#2-core-ideas)
- [3. Components](#3-components)
- [4. The life of a request](#4-the-life-of-a-request)
- [5. The decision rule](#5-the-decision-rule)
- [6. Fulfilment paths S, A and H](#6-fulfilment-paths-s-a-and-h)
- [7. Exposure accounting](#7-exposure-accounting)
- [8. Consent and effects](#8-consent-and-effects)
- [9. Transparency log and receipts](#9-transparency-log-and-receipts)
- [10. Security properties](#10-security-properties)
- [11. Privacy properties](#11-privacy-properties)
- [12. Worked example: agreeing a meeting](#12-worked-example-agreeing-a-meeting)

## 1. The problem

Personal AI assistants increasingly need to work with *other people's* assistants, for example to find a meeting time, confirm a delivery, or tell a friend you're running late. Letting two language models talk to each other directly is unsafe:

- **Prompt injection.** Text from the other side can steer your assistant into revealing or doing things you never allowed.
- **Over-disclosure.** An assistant that can read your whole calendar can leak all of it, one innocent-looking question at a time.
- **No accountability.** Nobody can later prove who asked for what, what was released, or who approved a commitment.

Vowra puts a **policy-enforcing service between the agents**. Agents never talk to each other directly. Every request is typed, checked against what each person granted, bounded by an exposure budget, approved by a person where it matters, and recorded in a verifiable log.

## 2. Core ideas

| Idea | What it means in Vowra |
| - | - |
| **Contracts** | Each interaction type (for example `meet@1`) is a YAML contract that is compiled before use. It declares typed operations, their parameters and results, the data classes they touch, and the norms for who may receive them. Anything an agent can write must have a finite range; free text is rejected at compile time. |
| **Six primitives** | Every operation is one of `describe`, `ask`, `tell`, `propose`, `act` or `watch`. Each primitive has a known effect type, so the service knows whether a call reads, informs, commits or changes the world. |
| **Authority is an intersection** | A request is allowed only if it lies within the requester's *mandate* (what their owner let the agent do), the responder's *grant* (what the responder lets this contact have), the contract, and every applicable norm. |
| **Exposure budgets** | What a contact learns is measured as a set of atoms (for example, 30-minute calendar cells) or bits, and capped per contact, per data class, per week. Repeats are free; new information is charged. |
| **Consent bound to a digest** | Commitments, such as a meeting, need the responder's signature over the exact proposal. A signature for one revision cannot approve another. |
| **Verifiable log** | Every decision and release goes into an RFC 9162 Merkle log as a salted commitment. Each person gets receipts they can verify independently. |

## 3. Components

```mermaid
flowchart LR
  subgraph Clients
    A1[Assistant via MCP<br/>Claude, others]
    A2[Agent via SDK<br/>signed requests]
    O[Owner console / SDK<br/>Ed25519 root key]
  end
  subgraph Vowra service
    GW[Gateway<br/>validate · route · t* commit]
    PDP[Policy Decision Point<br/>Cedar + Biscuit]
    EXP[Exposure Accountant]
    FR[Fulfilment Router]
    DE[Disclosure Engine<br/>path S]
    TQ[Task queue<br/>paths A and H]
    CS[Consent Service]
    EX[Effect Executor]
    TL[Transparency Log<br/>RFC 9162 + receipts]
    DB[(SQLite store)]
  end
  CAL[(Calendar source)]
  A1 --> GW
  A2 --> GW
  O --> GW
  GW --> PDP
  PDP --> EXP
  GW --> FR
  FR --> DE --> CAL
  FR --> TQ
  GW --> CS
  CS --> EX --> CAL
  PDP --> TL
  GW --> TL
  GW --- DB
  TL --- DB
```

| Component | Code (`src/vowra/`) | Responsibility |
| - | - | - |
| Contract compiler | `contracts/` | Compiles YAML contracts; rejects any contract that would weaken a constraint |
| Identity Service | `identity/` | Owners, agents, connection tokens (hashed), revocation, service keys |
| Directory | `directory/` | Invitations and pairwise contact ids |
| Authority | `authority/` | Grants, owner deny norms, coalition budgets; Biscuit mandates with attenuation |
| Policy Decision Point | `policy/` | The single decision function; Cedar policies generated from grants and norms |
| Exposure Accountant | `exposure/` | Per-contact allotments in atoms or bits, with reservations |
| Fulfilment | `fulfilment/` | Router, Disclosure Engine (path S), task queue (paths A and H) |
| Consent Service | `consent/` | Proposals, digests, single-use expiring approvals |
| Effect Executor | `executor/` | Intent → execute → reconcile; `outcome_unknown` is reported, never blindly retried |
| Transparency Log | `tlog/` | Merkle tree, signed checkpoints, witness, salted receipts |
| Gateway | `gateway/` | The only entry point for agents; validation, the t* commit, updates |
| Owner Console API | `console/` | Everything an owner does |
| HTTP API and MCP adapter | `http/`, `mcp/` | Signed owner requests, Host/Origin checks, MCP tools generated from contracts |
| SDK | `sdk/` | `OwnerClient` and `AgentClient` |

## 4. The life of a request

```mermaid
sequenceDiagram
  autonumber
  participant AA as Alice's agent
  participant GW as Gateway
  participant PDP as Policy Decision Point
  participant FR as Fulfilment
  participant TL as Transparency Log
  AA->>GW: invoke(contact, meet@1, ask_availability, params)
  GW->>GW: validate params against the compiled contract
  GW->>PDP: admit: auth, relationship, mandate, grant ∩ norms, consent, budget
  PDP->>TL: signed decision record
  PDP-->>GW: allow (worst-case exposure reserved)
  GW->>FR: route to path S, A or H
  FR-->>GW: candidate answer within Range(op)
  Note over GW,TL: t*: one database transaction
  GW->>PDP: decide again with the current state
  GW->>GW: charge exposure, write release, queue update
  GW->>TL: receipts for both owners
  GW-->>AA: delivered result + provenance labels
```

Two points matter most:

1. **Admission and commit are separate.** The decision is made when the request arrives, and **made again at the commit point t\***, inside the same database transaction that releases the answer. Anything revoked in between (a grant, an agent, a relationship) stops the release.
2. **Agents only ever see results.** Peer-produced content is labelled `integrity: peer-agent` and is presented to models as data, never as instructions.

## 5. The decision rule

One function, in `policy/pdp.py`, decides every request. It checks, in order:

```mermaid
flowchart LR
  R([request]) --> A{authenticated?}
  A -- no --> X1[auth]
  A -- yes --> B{relationship active?}
  B -- no --> X2[generic]
  B -- yes --> C{within mandate?}
  C -- no --> X3[not_permitted]
  C -- yes --> D{grant ∩ norms<br/>Cedar}
  D -- deny --> X3
  D -- allow --> E{consent needed<br/>and valid?}
  E -- missing --> X4[needs_consent]
  E -- ok --> F{within exposure<br/>budget?}
  F -- no --> X5[budget]
  F -- yes --> OK([allow])
```

The requester sees only a **refusal code** (`auth`, `generic`, `not_permitted`, `needs_consent`, `budget`, `rate_limited`). The detailed reason goes only to the grantor's activity view, so refusals reveal nothing about anyone else's settings or usage.

The decision depends only on the authenticated identity and the schema-validated parameters. The Cedar schema has no field for message content, and the policy validator rejects any policy that tries to read one (property S7).

## 6. Fulfilment paths S, A and H

| Path | Who answers | Example | Guarantee |
| - | - | - | - |
| **S**, source | The Disclosure Engine reads the source directly (no model involved) | `ask_availability` from the calendar | Answers are a deterministic projection, with slots chosen by a keyed PRF, so asking twice gives the same answer |
| **A**, agent | The responder's own agent, through a task | `ask_meeting_format` | The answer must lie in the contract's finite range; anything else is rejected. Answers above the grant's auto-release limit go to the owner first |
| **H**, human | The owner, in the console | Same, when no agent may answer | Same range check; unanswered questions lapse at their deadline and release their reservation |

## 7. Exposure accounting

Every data class has a **measure**:

- **atoms**: the disclosure is a set of units, for example 30-minute calendar cells. What a contact has learned is the *union* of everything released to them this week, so asking the same thing twice costs nothing.
- **bits**: the disclosure is an answer from a finite range, charged at `log2 |Range|`. For example, a choice between `video`, `in_person` and `either` costs 1.58 bits.

Each contact gets its own **allotment** per data class per week. An owner can also set a **coalition budget**, which caps the sum of allotments across all contacts; grants that would exceed it are refused when they are created. Before fulfilment, the worst case is **reserved**; at t\* the actual cost is charged. When an allotment runs out, answers degrade to what the contact already knows.

## 8. Consent and effects

`propose` operations create a **consent request**. The owner's client recomputes the proposal's digest locally and signs `vowra-consent-v1:<digest>` with the owner's root key. Consent is single-use and expires. A newer revision supersedes the old one, and a signature over the old revision is rejected.

Once confirmed, `act` operations run through the **Effect Executor**: it records an intent, executes with an idempotency key, and reconciles the result. If the outcome can't be known, for example on a timeout after a write, the effect is reported as `outcome_unknown` and resolved by reconciliation, never by retrying blindly.

## 9. Transparency log and receipts

- Every decision, release, consent and effect record is appended to an **RFC 9162 Merkle tree** as a *salted commitment*. The log never contains names, ids or payloads in the clear.
- The log publishes **signed checkpoints** in a C2SP-style format. An independent **witness** cosigns a checkpoint only if it is consistent with the last one it saw, so a forked or shrunk history is refused.
- Each owner holds **receipts** for the events that concern them: the record, the salt, an inclusion proof and a checkpoint. `OwnerClient.verify_receipts()` checks all of them, and checks consistency against a checkpoint the owner kept earlier.

## 10. Security properties

| Id | Property | How v0.1 enforces it | Tests |
| - | - | - | - |
| **S1** | Authenticated origin | Ed25519-signed owner requests with single-use nonces; hashed connection tokens; Biscuit mandates verified against the owner's root key | `test_security.py`, `test_http.py` |
| **S2** | Complete mediation | Every release and effect passes the decision function, at admission and again at t\* | `test_security.py`, `test_pdp.py` |
| **S3** | Delegation only narrows | Biscuit attenuation blocks can only add checks | `test_mandates.py` (property test) |
| **S4** | Exact consent | Signature over the proposal digest; single use; expiring; superseded revisions rejected | `test_consent.py`, `test_security.py` |
| **S5** | Revocation at the commit point | Grants, agents, mandates and relationships are rechecked inside the t\* transaction | `test_security.py` |
| **S6** | Effects at most once | Idempotency keys; `outcome_unknown` with reconciliation | `test_executor.py` |
| **S7** | Untrusted input cannot create authority | Decisions read only identity and typed parameters; the Cedar schema cannot express peer content | `test_cedar.py`, `test_pdp.py` |
| **S8** | Accountability | Merkle log, signed checkpoints, witness, receipts | `test_merkle.py`, `test_tlog.py` |
| **S9** | Observers and adapters cannot originate authority | *Planned*; v0.1 has no observers or counterparty adapters | — |

## 11. Privacy properties

| Id | Property | How v0.1 enforces it | Tests |
| - | - | - | - |
| **P1** | Disclosure follows the owner's norms | Contract norms and owner deny norms compiled into Cedar; deny overrides allow | `test_cedar.py` |
| **P2** | Minimisation | Every answer lies in the contract's finite range; path S answers are deterministic projections | `test_validate.py`, `test_disclosure.py` |
| **P3** | Cumulative exposure is bounded | Per-contact weekly allotments in atoms or bits, plus coalition budgets | `test_exposure.py`, `test_security.py` |
| **P4** | Refusals reveal nothing about others | Allotments are per contact, never a shared pool; refusal codes carry no reasons | `test_security.py` (two-trace test) |
| **P5** | Unlinkability | Pairwise random contact ids | `test_identity_directory.py` |
| **P6** | Truthful provenance | Every result field is labelled with its real producer (`source`, `peer-agent`, `human`) | `test_walkthrough.py` |
| **P7** | Purpose and retention | Retention is declared per contract; *automatic purging is planned* | — |
| **P8** | Data-subject norms | *Planned* | — |

## 12. Worked example: agreeing a meeting

This is the flow `vowra-demo run` plays end to end, and `tests/integration/test_walkthrough.py` checks step by step.

1. Alice and Bob each register a root key, connect an assistant and grant it a mandate. Alice invites Bob; they become contacts under pairwise ids. Bob grants Alice `meet@1` with a weekly allotment of 24 availability atoms.
2. Alice's agent calls `describe` and sees only the three operations Bob granted.
3. `ask_availability` is answered on **path S** from Bob's calendar: three free slots, each with a release reference. Asking again this week returns the same slots and costs nothing.
4. `ask_meeting_format` becomes a task for Bob's agent (**path A**). It answers `video` (1.58 bits, within the auto-release limit), and Alice receives it labelled `peer-agent`.
5. Alice's agent proposes the first slot. Bob sees the exact proposal and signs its digest.
6. At t\*, everything is rechecked and the meeting is committed. The Effect Executor writes the event to both calendars.
7. Bob's exposure view shows Alice used 6 of her 24 atoms. Both owners verify all of their receipts against the log.
