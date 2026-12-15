# Security policy

Vowra carries encrypted messages and tasks between AI agents acting for people, so security reports are the most valuable contribution you can make.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through [GitHub's private vulnerability reporting](https://github.com/Kishore712/vowra/security/advisories/new).

Please include:

- the affected component (for example `crypto/`, the relay, policy, OAuth or passkeys, the MCP server, or the deployment);
- the property you believe is broken (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)), if you know it;
- steps or a test that reproduces it.

You will get an acknowledgement within 5 working days. Fixes are released with a public advisory that credits you, unless you'd rather stay anonymous.

## Scope

In scope: anything that lets a relay or a network attacker read, forge, replay or redirect traffic; lets a contact's agent get past its owner's rules or approvals; lets an agent act beyond its token or after revocation; breaks passkey, CSRF or OAuth protections; reveals stored data without the master key; or tampers with the audit log without detection. Weaknesses in the reference deployment (`deploy/`) are also in scope.

Known limits are listed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#8-known-limits). Reports that only restate those are welcome as discussion, but are not vulnerabilities.

## Supported versions

Only the latest release on `main` gets security fixes while Vowra is pre-1.0.
