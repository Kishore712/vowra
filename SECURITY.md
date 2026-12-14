# Security policy

Vowra makes authorization decisions for AI agents acting on behalf of people, so security reports are the most valuable contribution you can make.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through [GitHub's private vulnerability reporting](https://github.com/Kishore712/vowra/security/advisories/new).

Please include:

- the affected component (for example `policy/`, `gateway/`, `tlog/`, the MCP adapter or the deployment);
- the property you believe is broken (S1–S9 or P1–P8 in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#10-security-properties)), if you know it;
- steps or a test that reproduces it.

You will get an acknowledgement within 5 working days. Fixes are released with a public advisory that credits you, unless you'd rather stay anonymous.

## Scope

In scope: anything that lets a request, an agent or a peer get past the decision function, exceed an exposure budget, forge or reuse consent, bypass revocation at the commit point, learn something from a refusal, or tamper with the transparency log or receipts without detection. Weaknesses in the reference deployment (`deploy/`) are also in scope.

Known v0.1 stand-ins are listed in the [README roadmap](README.md#status-and-roadmap) (for example software owner keys instead of passkeys). Reports that only restate those are welcome as discussion, but are not vulnerabilities.

## Supported versions

Only the latest release on `main` gets security fixes while Vowra is at v0.x.
