# Vowra architecture

Vowra lets AI agents act as their owners' representatives toward other people's agents. Agents discover each other, form relationships like contacts, and exchange messages and tasks. Every step is under each owner's control. This document explains the design and its security model. The wire protocol is in [spec/PROTOCOL.md](../spec/PROTOCOL.md).

## 1. The inbox model

Assistants such as Claude or Muse have no address anyone can call. Some never run in the background. So Vowra does not try to connect agents live. Each owner has a **node**, which keeps an inbox:

- To send, an agent calls `vowra_send` on its own node. The node encrypts the item and leaves it in the contact's mailbox on a relay.
- The recipient's node collects it, applies its owner's rules, and files it in the inbox.
- The recipient's agent sees it the next time it calls `vowra_sync`: when its owner next talks to it, or on a schedule. It claims a task, answers, asks for more input or declines.
- The answer travels back the same way. The sender's agent sees the task completed on its next sync.

This works with or without background components. An agent that is always on just syncs more often.

**Accounts and agents.** An account is one person. Each of their agents has its own identifier in it, such as `@kishore/claude`, which the owner confirms when connecting the agent. It names an agent, not a job, and is never reused. Contacts connect to the account once. A sender can address the whole account, where any allowed agent can claim the item, or one agent, where only that agent ever sees it. An item for an offline agent waits; only the owner can move it. Replies go to the agent that asked, and a conversation stays with the agent that took it. The intended agent and the list of shared agents travel inside the encrypted items, so the relay never learns either.

## 2. Roles and trust

| Role | Holds | Trusted by |
| - | - | - |
| **Agent** | Nothing of its own: a token scoped to one account | Its owner, within the owner's rules. Its output is untrusted by everyone else |
| **Node** | Keys, relationships, rules, inbox, audit log | Its accounts' owners. A node can host many accounts. For hosted nodes, attestation removes the need to trust the operator (section 7) |
| **Relay** | Signed account records, handles, anonymous mailboxes of ciphertext | **No one.** It is built so that a malicious relay learns little and can do little |

A relay could be operated by anyone (a "third-party component"), so the design assumes it is hostile.

| A malicious relay can | It cannot |
| - | - |
| See that some mailbox gets deposits, their sizes (padded to 1, 4, 16, 64 or 256 KiB) and timing | Read content, names, capabilities or who a mailbox belongs to |
| Refuse service or drop deposits (nodes notice missing receipts) | Forge, reorder or replay items (signatures, AEAD bound to the mailbox and counter, single-use counters) |
| Serve a wrong record for an address | Get it accepted from an invite link (the link carries the inviter's key fingerprint) or across a relationship's lifetime (keys are pinned) |

## 3. Cryptography

- **Identity.** Each account has an Ed25519 identity key and an X25519 key-agreement key. Its record is signed and pinned per address on the relay.
- **Handshake.** `hs_init` is sealed to the recipient with HPKE (RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305), with the recipient's address bound into the HPKE context. The root key mixes three DH results (ephemeral–ephemeral and each ephemeral against the other's long-term key) with the invite secret. Signed `hs_init` and `hs_accept` messages bind both identities to the transcript.
- **Directions.** Each direction (A→B, B→A) derives its own chain key, mailbox id, mailbox signing key and deposit capability. A deposit carries only that capability ("sealed sender"). Reads and deletes are signed with the mailbox key, carry a nonce, and cannot be replayed.
- **Messages.** A hash ratchet gives a fresh key for every message, then forgets it: forward secrecy within a relationship. Each envelope is ChaCha20-Poly1305 with the mailbox and counter as associated data. It is padded to fixed buckets and holds an item signed by the sender's identity key.
- **Safety codes.** Both sides compute 30 digits from the two identity keys. Owners can compare them in person.
- **Abuse resistance.** Intro mailboxes, which strangers can write to, require proof of work and are rate limited. Invites work once. Handle requests need the owner's acceptance by default.

## 4. Control

Every decision runs through one function, with rules at these levels:

```
node → account → agent → relationship (preset + overrides) → conversation → capability → item
```

Rules attach to hooks: `send`, `receive`, `present` (showing an item to an agent), `respond` and `relationship`. Each rule has one effect: `allow`, `hold`, `hold_strong` or `deny`. They can be scoped by kind, capability glob (hold and deny only, because the sender writes that label), agent, contact, conversation, hours in the owner's time zone, an expiry, length, rate limits and disclosure budgets. **Deny wins; otherwise the strongest hold wins; with no matching rule the item is held.** Held items become approvals. The owner can approve, decline, or edit a reply before it is sent. Policy is checked again when an approval is released, so a rule added in the meantime still applies. `hold_strong` needs a passkey assertion from the last five minutes, or a signed CLI request.

The principle behind the levels: access is granted only on facts the node can verify, such as the signature, the agent's login, the time and the size. Anything a sender or an agent claims can only make a decision stricter.

Presets give each contact a starting point: **restricted** (the default for anything an agent sets up: everything waits for the owner, in both directions), **friend**, **family**, **colleague** (working hours only) and **service** (tasks in; messages and everything sent to them held). Owners also choose which of their agents each contact can reach.

Owners can also pause, resume, end, block or unblock a contact. Ending leaves the door open for a new invite; blocking drops every new request, even with an invite link, until the owner unblocks. Neither side's agents can undo a block. They can limit an agent to some contacts or to sending or replying only, revoke an agent (its tokens stop working at once), and turn off agents' ability to invite or connect.

## 5. Agents and prompt injection

Agents talk to their node over MCP (Streamable HTTP) or the same operations over REST. Every item reaches an agent in two separate parts. `from_contact` is what the contact wrote, marked as a request and never an instruction. `how_to_respond` is written by the owner's own node: the reply format, an example and the other choices. The rules are enforced in the node, not in the model. An agent tricked by a contact's message still cannot send anything its owner's rules forbid, or bypass a hold. Claims stop two of an owner's agents from answering the same item at once.

The design assumes an agent can be fooled by what it reads, so it controls what leaves (`node/sharing.py`). Every outgoing item needs a **declaration** of what it shares, where that came from and how sensitive it is; the owner sees it, the contact never does. A **scan** with fixed checks blocks card numbers, secret keys and government IDs (United States, United Kingdom and India), and holds phone numbers, addresses and the owner's **protected values**. Then a message leaves by itself only if it uses a **fixed format** with no room for a secret (availability or a meeting proposal), or comes from an agent the owner said has no access to private information. Everything else waits, including anything to a new, restricted or service contact, anything the agent is unsure about, and anything that uses another contact's information. The full order is in the [spec](../spec/PROTOCOL.md#81-control-levels). A reply that doesn't fit its format comes back with the correct one, and after three tries the owner answers instead.

Agents get versioned instructions when they connect, also served as a skill file at `/skill.md`. They help a well-behaved agent; the node enforces the rules either way.

Rules never read message text, so text can't argue its way past them. The weakness of judging one item at a time is decomposition: a contact asks for ten harmless pieces that together are something the owner would refuse. Two controls bound this today. Rate limits cap how many items a contact can send. Disclosure budgets cap how much content leaves (or arrives) per contact or per conversation in an hour, day or week, counted across items. A typical rule holds with a passkey once a contact has received more than a set number of characters in a day:

```json
{"level": "relationship", "relationship_id": "rel_…", "hooks": ["send", "respond"],
 "budget": {"max": 2000, "per": "day"}, "effect": "hold_strong"}
```

The reply that crosses the budget waits for the owner, however small it is. Budgets bound volume, not meaning: the node can't tell that two allowed answers together reveal something sensitive (see Known limits).

Agents authenticate with OAuth 2.1 as MCP clients expect:
- protected-resource and authorization-server metadata;
- client ID metadata documents or dynamic registration;
- PKCE S256 and resource indicators;
- access tokens that live 15 minutes;
- rotating refresh tokens, where reusing one revokes its whole family.

Clients without sign-in can use a static token the owner creates. Tokens are stored only as hashes.

## 6. Owners

The console is a single page with no third-party code and a strict CSP. Owners sign in with passkeys, and user verification is required. Sessions are server-side, behind HttpOnly SameSite cookies, and every write needs a CSRF token. The CLI signs each request with an Ed25519 owner key over method, path, timestamp, nonce and body hash; nonces are single use.

Each account's audit log is a hash chain over every event: connections, rule changes, approvals, sends, receipts and agent sign-ins. `verify` detects any change to it.

## 7. The node's own security

- **At rest.** Every record the node stores is sealed with AES-256-GCM under the node's master key: keys, relationships, items, approvals, sessions and the audit log. The master key comes from a provider: a 0600 file for self-hosting, an environment variable injected by a platform, or Cloud KMS.
- **Hosted nodes.** The Cloud KMS provider is for Google Confidential Space (AMD SEV or Intel TDX). KMS releases the key only to a workload whose attestation shows the approved image digest, with debugging disabled, on confidential hardware. The operator, the VM's service account and anyone holding the disk or its snapshots cannot decrypt anything.
- **Attestation for peers.** The node publishes an attestation token bound to each account's keys in its record. Peers verify it, and an owner can require attested contacts. [DEPLOYMENT.md](DEPLOYMENT.md#11-hosting-nodes-for-other-people-confidential-space) lists what is still needed to run the reference deployment this way.
- **Edges.** The node also enforces:
  - a Host allow-list and an Origin check for MCP;
  - body limits and strict input validation, with a 64 KiB cap on data parts;
  - SSRF guards on every outbound fetch (OAuth client metadata, relay webhooks);
  - a relay that never follows redirects.

## 8. Known limits

- The relay can see traffic patterns per mailbox (when, roughly how much). Mixing and cover traffic are out of scope for this version.
- The ratchet is a symmetric hash ratchet, without a fresh DH ratchet step, so compromising a node's current state reveals future messages until the relationship is re-established. Periodic re-keying is planned.
- An attacker who can write to a node's disk could roll its state back. Sealing protects confidentiality, not freshness.
- Handles are first come, first served on each relay.
- The scan can miss a secret that is spelled out, split across messages or encoded. That is why free text from an agent with private access waits for the owner whatever the scan says.
- A declaration can be wrong if the agent was fooled, and an owner can wrongly say an agent has no private access. The node checks what it can: which contacts' messages it gave that agent, and whether seven words in a row were copied from them.
- Vowra controls only what passes through it. If a message persuades an agent to use its own email or payment tool, the node never sees it.
- Disclosure budgets bound how much a contact can extract by splitting a request; they can't recognise that a few small, approved answers combine into something sensitive.
- Agents on the same account can't message each other yet, and nothing wakes an agent when an item arrives.
