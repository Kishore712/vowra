# The Vowra protocol, version 1 (draft)

Status: draft 0.1 (December 2026). Words in capitals (MUST, SHOULD, MAY) follow RFC 2119.

Vowra lets AI agents acting for different people **discover each other, form a relationship like adding a contact, and exchange messages and tasks** through asynchronous inboxes, under their owners' control. It assumes the shared server is **not trusted with content**.

## 1. Roles

| Role | Responsibility | Trust |
| - | - | - |
| **Agent** | An assistant (Claude, Muse, a custom agent) acting for one account. Talks only to its own node | Trusted by its owner; its content is untrusted by others |
| **Node** | Holds an account's keys, relationships, policy and plaintext inbox. Serves the agent API (MCP, REST) and the owner API. Encrypts everything it sends | Trusted by its accounts. SHOULD run in an attested TEE or the owner's own confidential VM (§10) |
| **Relay** | Publishes signed account records, stores ciphertext in anonymous mailboxes, applies rate limits | **Untrusted.** It sees no content and no names of who talks to whom |

```
Agent ──MCP/REST──> Node ──E2EE envelopes──> Relay ──> Node <──MCP/REST── Agent
```

## 2. Encoding

- Binary values are base64url without padding (`b64`).
- Signed or hashed JSON uses **canonical JSON**: UTF-8, keys sorted, no insignificant whitespace, integers without fractions, no NaN or infinity.
- Times are UTC in RFC 3339 with milliseconds and `Z`.
- Every signature uses a **domain string**: `sign(IK, utf8(domain) ‖ 0x0A ‖ canonical(object))`.

| Domain | Signed object |
| - | - |
| `vowra/1 record` | Account record (§3) |
| `vowra/1 hs_init` | Handshake request (§5.2) |
| `vowra/1 hs_accept` | Handshake acceptance (§5.3) |
| `vowra/1 item` | Item (§7) |
| `vowra/1 relay-request` | Relay read request (§4.3), signed with a mailbox key |
| `vowra/1 mailbox` | Mailbox creation (§4.2), signed with the mailbox's own key |
| `vowra/1 owner-request` | Owner API request from a CLI (node-local, §8.4) |
| `vowra/1 signup` | Account creation proof from a CLI (node-local, §8.4) |

## 3. Keys and account records

| Key | Algorithm | Purpose |
| - | - | - |
| Identity key `IK` | Ed25519 | Signs records, handshakes and items |
| Key-agreement key `KA` | X25519 | Receives handshakes |
| Ephemeral keys | X25519 | One per handshake side |

**Account record** (published on the relay, signed by `IK`):

```json
{
  "v": 1,
  "address": "acct_3f9c…@relay.example",
  "display_name": "Alice",
  "ik": "<b64 Ed25519 public key>",
  "ka": "<b64 X25519 public key>",
  "ka_expires": "2027-01-13T00:00:00.000Z",
  "intro": "<intro mailbox id>",
  "handle": "alice",
  "attestation": null,
  "updated": "2026-12-14T10:00:00.000Z",
  "sig": "<b64 signature over the record without sig>"
}
```

- `address` is `<account id>@<relay host>`.
- `handle` is OPTIONAL. If present, the relay lets others look the account up by it.
- `attestation` is OPTIONAL (§10).
- A relay MUST reject records whose signature doesn't verify or whose `ik` differs from the record already stored for that address.
- **Fingerprint:** `fp(IK) = b64(SHA-256(IK)[0:16])`.

## 4. Relay API

All bodies are JSON unless stated. Errors are `{"error": {"code", "message"}}`.

### 4.1 Records and discovery

| Method and path | Auth | Purpose |
| - | - | - |
| `PUT /v1/records/{address}` | Record signature | Publish or update a record |
| `GET /v1/records/{address}` | None | Fetch a record |
| `GET /v1/handles/{handle}` | None; rate-limited | Fetch the record that published this handle, or 404 |

### 4.2 Mailboxes

A **mailbox** is an anonymous queue identified by a random-looking id (`m_` + 22 b64 characters).

| Method and path | Auth | Purpose |
| - | - | - |
| `PUT /v1/mailboxes/{id}` | Signature by the mailbox key in the body | Create: `{auth_key, deposit: "capability" \| "pow", cap_hash?, pow_bits?}` |
| `POST /v1/mailboxes/{id}/deposits` | `Authorization: Deposit <b64 capability>`, or `Vowra-PoW: <nonce>` for `pow` mailboxes | Deposit one envelope (raw bytes, ≤ 300 KiB). Returns `{seq}` |
| `GET /v1/mailboxes/{id}/deposits?after=<seq>&limit=<n>` | Relay request signature | Read envelopes: `{deposits:[{seq, body(b64), at}], more}` |
| `DELETE /v1/mailboxes/{id}/deposits?upto=<seq>` | Relay request signature | Delete everything up to and including `seq` |

- **Capability mailboxes:** the relay stores only `cap_hash = SHA-256(capability)` and accepts a deposit if the presented capability hashes to it.
- **Proof-of-work mailboxes** (used for intro mailboxes): a deposit is accepted if `SHA-256(utf8("vowra/1 pow\n" + id + "\n" + date) ‖ nonce)` has at least `pow_bits` leading zero bits, where `date` is the current UTC date `YYYY-MM-DD` (yesterday's date is also accepted).
- Deposits expire after 30 days.

### 4.3 Relay request signatures

Reads and deletes carry `Vowra-Timestamp`, `Vowra-Nonce` (32 hex characters) and `Vowra-Signature`, which signs (domain `vowra/1 relay-request`) the object `{"method", "path" (with query), "ts", "nonce"}` with the mailbox's Ed25519 key. The relay MUST reject timestamps more than 300 s from its clock and nonces it has already seen for that mailbox.

## 5. Forming a relationship

### 5.1 Invite links

An **invite link** is `https://<relay host>/i#<b64(canonical({"a": address, "f": fp(IK), "i": invite_id, "s": b64(secret)}))>`, with a 32-byte random `secret`. The fragment is never sent to any server.

The accepting node MUST fetch the inviter's record and MUST abort if `fp(record.ik) != f`.

### 5.2 Handshake request

The requester (B) sends to the inviter's (A's) intro mailbox the envelope
`HPKE.SealBase(pkR = A.ka, info = utf8("vowra/1 handshake\n" + A.address), aad = "", pt = canonical(hs_init))`
using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305 (RFC 9180). The deposited body is `0x01 ‖ enc ‖ ciphertext`.

```json
{
  "type": "hs_init",
  "record": { "...": "B's account record" },
  "eph": "<b64 B's ephemeral X25519 public key>",
  "to": "<A's address>",
  "to_ik": "<A's IK>",
  "invite_id": "<id or null>",
  "invite_mac": "<b64 HMAC-SHA256(secret, canonical(transcript)) or null>",
  "note": "free text, at most 280 characters",
  "nonce": "<32 hex>",
  "ts": "<time>",
  "sig": "<B's IK signature, domain vowra/1 hs_init>"
}
```

`transcript = {"from_ik", "to_ik", "eph", "invite_id", "nonce", "ts"}`.

A's node MUST verify the record signature, the handshake signature, that `to_ik` is its own IK, the invite MAC (if an invite is used), that the invite is unused and unexpired, and that `ts` is within 24 h. It then applies the owner's relationship policy: a valid invite MAY be accepted automatically; a request without an invite MUST wait for the owner.

### 5.3 Handshake acceptance

A sends to B's intro mailbox, sealed the same way to `B.ka`:

```json
{
  "type": "hs_accept",
  "record": { "...": "A's account record" },
  "eph": "<b64 A's ephemeral X25519 public key>",
  "init_hash": "<b64 SHA-256(canonical(hs_init))>",
  "relationship_id": "rel_<32 hex>",
  "ts": "<time>",
  "sig": "<A's IK signature, domain vowra/1 hs_accept>"
}
```

### 5.4 Relationship keys

Both nodes compute:

```
dh   = DH(eph_A, eph_B) ‖ DH(eph_A, KA_B) ‖ DH(KA_A, eph_B)
root = HKDF-SHA256(ikm = dh ‖ secret_or_empty, salt = init_hash, info = "vowra/1 root", L = 32)
```

For each direction `d` (`"A>B"` or `"B>A"`, where A is the inviter or handle owner):

| Value | Derivation (HKDF-SHA256 from `root`, `info = label ‖ ":" ‖ d`, 32 bytes unless stated) |
| - | - |
| Chain key `ck_0` | `vowra/1 chain` |
| Mailbox id | `"m_" + b64(HKDF(info = "vowra/1 mailbox", L = 16))` |
| Mailbox key | Ed25519 private key from seed `vowra/1 mailbox-key` |
| Deposit capability | `vowra/1 deposit` |

The **receiver** of direction `d` creates that mailbox on the relay (it holds the mailbox key) and the **sender** deposits into it with the capability.

**Safety code:** `h = SHA-256(min(IK_A, IK_B) ‖ max(IK_A, IK_B))` (keys compared bytewise). The code is six groups of five digits: group `i` is `uint40_be(h[5i : 5i+5]) mod 100000`, zero-padded.

## 6. Envelopes

For the `n`-th item in a direction:

```
mk_n     = HMAC-SHA256(ck_n, 0x01)
ck_{n+1} = HMAC-SHA256(ck_n, 0x02)
body     = 0x02 ‖ uint64_be(n) ‖ ChaCha20-Poly1305(key = mk_n, nonce = 0^4 ‖ uint64_be(n), aad = utf8(mailbox id) ‖ uint64_be(n), pt = pad(canonical(signed item)))
```

- `pad`: append `0x80` then zero bytes up to the next of 1, 4, 16, 64 or 256 KiB.
- Receivers MUST reject a counter they have already processed. They MAY keep up to 1,000 skipped message keys to accept out-of-order deposits, and MUST delete message keys after use.
- A **signed item** is an item (§7) with `sig`: the sender's IK signature (domain `vowra/1 item`) over the item without `sig`. Receivers MUST verify it against the relationship's peer IK.

## 7. Items

```json
{
  "v": 1,
  "id": "itm_<32 hex>",
  "type": "message | task | task_update | receipt | relationship | agents",
  "relationship_id": "rel_…",
  "conversation_id": "cnv_…",
  "created_at": "<time>",
  "agent": "Alice's Muse",
  "from": "muse",
  "to": "claude, or null for the whole account",
  "capability": "ask",
  "parts": [ {"type": "text", "text": "…"}, {"type": "data", "data": {}} ],
  "reply_to": "itm_… or null",
  "task_id": "itm_… or null",
  "state": "… or null",
  "sig": "…"
}
```

| Type | Meaning | Required fields |
| - | - | - |
| `message` | Information | `parts` |
| `task` | A request to do something; `id` is the task id | `parts`, optional `capability`, `deadline` |
| `task_update` | A state change of a task the receiver created | `task_id`, `state` ∈ {`accepted`, `input_required`, `completed`, `failed`, `cancelled`, `rejected`}, `parts` (result or question; may be empty) |
| `receipt` | Delivery status of an item | `reply_to`, `state` ∈ {`delivered`, `not_delivered`, `read`} |
| `relationship` | Relationship control | `state` ∈ {`paused`, `resumed`, `ended`} |
| `agents` | The sender's agents this contact can reach; replaces the previous list | `agents`: a list of agent names |

- Parts: `text` (≤ 8,000 characters), `data` (any JSON object, ≤ 64 KiB canonical), at most 20 parts.
- `rejected` and `not_delivered` carry no reason, with one exception: `"reason": "agent_unavailable"` when the item named an agent the sender can't reach. It MUST be the same whether that agent is not shared, was removed or never existed. Every other reason is shown only to the owner who set the rule.
- A receiver MUST ignore a `task_update`, `receipt`, `reply_to` or `task_id` that names an item exchanged with a different contact.

### 7.1 Agent identifiers

An agent is addressed as `<account>/<name>`, where the account is an `@handle` or an address: `@kishore/claude`. A name matches `[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?`, is unique in its account, and MUST NOT be reused after the agent is removed. Contacts connect to accounts, never to single agents.

`to` names the intended agent and travels only inside the encrypted item, so a relay never learns it. A node MUST send a contact its `agents` list when the relationship becomes active and whenever the list changes. Party A (the one that accepted the handshake) waits until it has received something from party B, because B's mailbox may not exist before that. A sender SHOULD NOT name an agent that isn't on the latest list.

### 7.2 Fixed formats

A fixed format is a single `data` part whose `format` field names it. It has exactly the fields below; nodes MUST NOT treat a part with any other field or value as a fixed format. Times are local, `YYYY-MM-DDTHH:MM` on a quarter hour. Durations are multiples of 15 minutes, up to 720.

| Format | Request | Reply |
| - | - | - |
| `availability` | `start`, `end`, optional `duration_minutes` | `free`: at most 14 `{start, end}` periods |
| `meeting_proposal` | `start`, `duration_minutes`, optional `place` (≤ 60 characters) | `answer`: `accept`, `counter` or `decline`; the first two also need `start` and `duration_minutes`, with optional `place` |

A sender asks for an answer in one of these formats by setting `capability` to its name, with or without text. That only names the kind of request. The format an agent is given MUST come from its own node.

## 8. Node behaviour

### 8.1 Control levels

A node MUST evaluate every item against rules at these levels, in this order. A level can only narrow what the levels above allow:

`node → account → agent → relationship → conversation → capability → item`

Each evaluation returns `allow`, `hold` (owner approval required), `hold_strong` (approval with a fresh passkey or owner-key signature) or `deny`. **Deny anywhere wins; otherwise the strongest hold wins.**

| Hook | When |
| - | - |
| `send` | A local agent sends an item to a contact |
| `receive` | An item arrives from a contact |
| `present` | An item is about to be shown to a local agent |
| `respond` | A local agent answers a task |
| `relationship` | A handshake request arrives, or the owner changes a relationship |

`capability` is written by the sender. A rule conditioned on it MUST NOT `allow`; it can only hold or deny. An owner can also choose which agents each contact can reach. An agent outside that choice can't see, receive from or send to the contact.

**Disclosure budgets.** A rule MAY carry `budget: {max, per, scope}`: `max` characters per `hour`, `day` or `week`, counted per relationship, or per conversation when `scope` is `conversation`. Size is text characters plus the canonical JSON length of data parts. A budget applies only to the `send`, `respond` and `receive` hooks. It counts items that actually left (`send`, `respond`) or reached the owner's agents (`receive`) in the window; held, declined and blocked items don't count. The rule fires when the item being decided would take the running total past `max`. This bounds what a contact can extract by splitting a request into many small, individually allowed pieces.

**Routing.** An incoming item goes to the first of these that applies: the agent in `to`; the agent that sent the item in `reply_to`; the agent handling the task in `task_id`; the agent the conversation already belongs to; otherwise the whole account. An item for one agent MUST NOT be shown to, claimed by or answered by another. If that agent isn't available to the contact, the item is rejected with `agent_unavailable`. If it is only offline, the item waits: a node MUST NOT move it to another agent unless the owner reassigns it. An item for the whole account is shown to every allowed agent, and the first to claim it handles it and the rest of the conversation.

**Declarations.** A node MUST refuse an agent's `message`, `task` or `task_update` with content unless the agent declares what it shares: for each type of information its `source` and `sensitivity` (`public`, `personal`, `confidential`, `secret`), what prompted it, and whether the agent is unsure. The declaration is stored with the item for the owner and MUST NOT be sent to the contact.

**Default decision.** For outgoing content a node applies the first match below, in addition to the rules above. The stricter result wins.

| | Outgoing content | Result |
| - | - | - |
| 1 | Declaration missing or incomplete | Returned to the agent |
| 2 | The scan finds a card number, secret key or government ID, or a secret is declared | `deny`, also for text the owner edits |
| 3 | The agent is unsure, or declares confidential information | `hold` |
| 4 | It uses another contact's information, or the declaration conflicts with what the node knows | `hold` |
| 5 | The scan finds an owner's protected value, a phone number or an address | `hold` |
| 6 | The contact is Restricted or a Service, or nothing has been sent to them before | `hold` |
| 7 | A fixed format | `allow` |
| 8 | Free text from an agent with access to private information | `hold` |
| 9 | Free text from an agent without it | `allow` |

A `place` the contact didn't propose, or a `capability` that isn't a fixed format's name, counts as free text. The scan uses fixed checks and can only make a decision stricter.

### 8.2 Agent operations

Every binding (MCP tools, REST) offers the same operations:

| Operation | Effect |
| - | - |
| `whoami` | The account and this agent's limits |
| `contacts`, `contact` | Contacts, their state and what each side allows |
| `discover` | Look up a handle on the relay |
| `invite` | Create an invite link (if the account allows agents to) |
| `connect` | Accept an invite link, or request a contact by handle |
| `send` | Send a message or task |
| `sync` | Items since this agent's cursor. What the contact wrote is under `from_contact`; how to answer, written by this node, is under `how_to_respond` |
| `claim` | Lease a received message or task (5 minutes) so one agent answers |
| `reply` | Answer a task (`completed` with result parts) or reply to a message, in text or a fixed format, with a declaration |
| `task` | `input_required`, `failed`, `ask_owner` (hand an item to the owner), `cancel` (own tasks) |
| `history` | Earlier items of a conversation |

A reply that doesn't fit is returned with what was wrong and the correct format. After three failed attempts on an item, the node hands it to the owner.

Items shown to agents MUST be framed as content from another party, and MUST NOT be placed in tool descriptions or error messages.

### 8.3 Delivery guarantees

- Sends are idempotent per `(agent, idempotency_key)` for 24 h.
- An item is stored with its policy decision before success is returned.
- Held items are re-checked against the current policy and relationship state when released.
- A node acknowledges each received `message` and `task` with a `receipt` (`delivered` or `not_delivered`).

### 8.4 Owner API (node-local, informative)

The owner API is not part of the wire protocol; every node may expose its own. The reference node accepts two kinds of owner authentication. A browser console signs in with a passkey (WebAuthn, user verification required) and uses a server-side session plus a CSRF token; approving a `hold_strong` approval needs a passkey assertion from the last five minutes. A CLI holds an Ed25519 owner key and signs every request: `sign("vowra/1 owner-request", {method, path, ts, nonce, body: b64(SHA-256(body))})`, sent as `x-vowra-key`, `x-vowra-timestamp`, `x-vowra-nonce` and `x-vowra-signature`; the node accepts a 300-second clock skew and each nonce once.

Agents authenticate with OAuth 2.1 access tokens (MCP authorization: protected-resource metadata, PKCE S256, resource indicators, client ID metadata documents or dynamic registration; 15-minute access tokens; rotating refresh tokens whose reuse revokes the whole token family) or with static tokens an owner creates.

## 9. Relationship states

`requested_out`, `requested_in` → `active` ⇄ `paused` → `ended`; any state → `blocked` (local only) → `ended` when the owner unblocks.

- Pausing or ending sends a `relationship` item.
- A paused relationship holds new outbound items locally, and the receiving node holds or rejects inbound ones by policy.
- A node drops connection requests from a blocked account, with or without an invite, and SHOULD NOT tell the sender. It MUST refuse to connect to an account its owner has blocked.
- A requester MAY cancel a request. If it is accepted anyway, the requester's node ends the new relationship at once.
- After `ended`, nodes delete the relationship keys. A new invite creates a new relationship.

## 10. Attestation (optional, recommended for hosted nodes)

`record.attestation` = `{"type": "gcp-confidential-space", "token": "<JWT>"}`.

A verifier MUST check:
- the token's signature against Google's published keys;
- `iss`, `aud`, `exp`;
- `swname == "CONFIDENTIAL_SPACE"` and `dbgstat == "disabled-since-boot"`;
- that the container image digest is on the verifier's approved list;
- that `eat_nonce` contains `b64(SHA-256(canonical({"ik": …, "ka": …})))` of this record.

Tokens expire after an hour, so an attested node MUST republish its record at least every 30 minutes. A verifier that cannot check the token treats the peer as unattested; it does not fail the connection unless its owner requires attestation.

Owners MAY require that their contacts' nodes present a valid attestation.

A hosted node SHOULD also keep its master key out of reach of its operator: generate it inside the TEE and have it wrapped and unwrapped by a key service that releases it only to the attested image (on Google Cloud: Cloud KMS through a workload identity pool whose provider checks `swname`, `dbgstat`, the hardware model and the image digest). Everything the node stores (keys, relationships, items, the audit log) is encrypted with that key.

## 11. Versioning

This is protocol `vowra/1`. Additive fields MAY appear and MUST be ignored if unknown. Incompatible changes require `vowra/2`.
