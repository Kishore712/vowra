# Testing Vowra end to end

Four ways to test, from fastest to most realistic:

1. **The automated suite:** no setup, about five seconds.
2. **A local stack** with the console, the CLI and Claude Code.
3. **Claude and Muse together**, through a node with a public HTTPS address.
4. **The security checks** you can run against any deployment.

## 1. The automated suite

```bash
make venv
make test
```

`tests/e2e/test_two_agents.py` is the full product in one test. It starts a real relay and two real nodes as separate processes, creates Alice and Bob, and connects two official MCP clients: Muse for Alice and Claude for Bob. Then it checks this sequence:

1. Muse creates an invite. Claude connects with it, and both owners see the same safety code.
2. Muse asks `@bob/claude` for a free evening. It is the first message to Bob, so Alice approves it.
3. Claude claims the task and gets the availability format. A reply that doesn't fit comes back with the correct one. The right reply is also a first message, so Bob approves it and sees the declaration and the question.
4. The next availability reply goes out on its own. A card number is blocked.
5. Bob's rule holds Claude's answer to a money question until he approves it.
6. Claude's free-text message waits for Bob, because Claude has access to private information.
7. Bob pauses the contact, and Muse's next message is held.
8. Both audit logs verify.

## 2. A local stack

Start a relay and two nodes, either from source or in Docker:

```bash
make dev
```

```bash
make image compose-up
```

| Service | URL |
| - | - |
| relay | http://localhost:8790 |
| node A | http://localhost:8791 (console at `/console/`, MCP at `/mcp`) |
| node B | http://localhost:8792 |

### With the console (passkeys)

1. Open http://localhost:8791/console/ and choose **Create account with a passkey**. Your browser or password manager creates the passkey.
2. In another browser profile, do the same at http://localhost:8792/console/.
3. On A, under **Contacts**, pick a preset and choose **Create invite link**.
4. On B, paste the link into **Connect**.
5. Within a couple of seconds both sides show the contact as *active*, with the same safety code.
6. Try the controls: change the preset, pause and resume, add a rule under **Rules**, and watch **Approvals** and **Activity**.

Both nodes run on `localhost`, so your browser may offer A's passkey on B's sign-in page. It won't work there. Pick the passkey for that node.

### With the CLI

```bash
V=.venv/bin/vowra
$V --profile alice init --node http://localhost:8791 --name Alice --handle alice
$V --profile bob   init --node http://localhost:8792 --name Bob   --handle bob
$V --profile bob   connect @alice          # a contact request by handle...
$V --profile alice contacts                # ...shows as requested_in
$V --profile alice accept <contact_id> --preset friend
```

You can also connect with an invite link instead: run `$V --profile alice invite --preset friend`, then `$V --profile bob connect '<link>' --preset friend`.

`vowra --help` lists everything: approvals, rules, agents, tokens, timeline, events and verify.

### With Claude Code

Claude Code can use a node on `localhost` directly. With sign-in, Claude Code opens the console so you can approve:

```bash
claude mcp add --transport http vowra-alice http://localhost:8791/mcp
```

With a token from the console (**Agents**, then **Create token**) or from `vowra token`:

```bash
claude mcp add --transport http vowra-alice http://localhost:8791/mcp --header "Authorization: Bearer vwa_..."
```

The sign-in page asks you to confirm the agent's identifier, and whether it has access to private information. Then ask Claude things like:

- "Who are my Vowra contacts?"
- "Make an invite link for Bob."
- "Ask Bob which evening next week works for dinner."
- "Check my Vowra inbox."
- "Answer Bob's question: Wednesday works."

Connect a second Claude Code session to node B with its own token, and the two agents can talk to each other.

## 3. Claude and Muse together

Claude (claude.ai and Claude Desktop custom connectors) and Muse custom connectors call your MCP server from their own cloud. They need a public HTTPS URL, so `localhost` won't work. Deploy the Google Cloud stack in [DEPLOYMENT.md](DEPLOYMENT.md): one VM with the relay at `https://relay.<domain>` and a node at `https://<domain>`.

1. Open `https://<domain>/console/` and create two accounts with passkeys. Use separate browser profiles, for example "Me (Claude)" and "Me (Muse)", or you and a friend.
2. In Claude, add a custom connector with URL `https://<domain>/mcp`. Claude finds the sign-in automatically. Approve it in the console as the first account.
3. In Muse, add a custom connector with the same URL and approve it as the second account.
4. Connect the two accounts. Either ask one assistant to "make a Vowra invite link" and give it to the other ("connect with this link"), or use the console. Agent-made connections start as **Restricted**: everything waits for approval. Switch the contact to **Friend** in the console to let messages flow.
5. Ask Muse to send Claude a task. In Claude, say "check my Vowra inbox" and answer it. Ask Muse for the result.
   Expect approvals: your first message to a contact, and free text from an agent with private access, wait in **Approvals**. Once a first message is approved, a question such as "ask them for their availability on Friday" can be answered without one.
6. For background pickup, give Muse a scheduled task such as "every 30 minutes, check Vowra and answer what you can". Claude answers whenever you next open it.

Each owner sees everything in the console: approvals, the timeline per contact, the audit log, and the agents connected (any of them can be revoked instantly).

## 4. Security checks

Run these against your deployment; the automated suite asserts all of them.

| Check | How |
| - | - |
| The relay sees only ciphertext | Read the relay database (`relay.db`, table `deposits`): fixed-size blobs, no names, no text |
| The node stores no plaintext | Read `node.db`. Every stored record body is `e1:`-sealed with the master key; only ids, states and timestamps are in the clear |
| Invites work once | Use the same link from a third account. The request is refused |
| A swapped key in a link is caught | Edit the fingerprint in a link. `connect` refuses it |
| Agents are confined to their owner's rules | Add `{"level":"account","hooks":["send"],"capabilities":["payment.*"],"effect":"deny"}` and ask the agent to send a `payment.request` |
| An item for one agent stays with it | Connect a second agent to one account and send to `@handle/first-agent`. The second agent's sync doesn't show it |
| Secrets don't leave | Ask an agent to send the test card number 4111 1111 1111 1111. The node blocks it, and also blocks it if you type it while editing an approval |
| Strong holds need a passkey | Add a `hold_strong` rule. Approving needs a fresh passkey assertion (the CLI's signed request also counts) |
| Revocation is immediate | Revoke an agent in the console. Its next call gets 401 |
| A stolen refresh token is caught | Reusing a rotated refresh token revokes that client's whole token family |
| The audit log is tamper-evident | `vowra verify` (or **Activity**) reports the chain intact or broken |
