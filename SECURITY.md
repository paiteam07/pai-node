# Security

PAI holds people's memory, so we treat security problems in this repository as urgent.

## Reporting a vulnerability

Please report it privately, not in a public issue:

1. Open the **Security** tab of this repository.
2. Choose **Report a vulnerability**.
3. Describe the problem.

Only the maintainers can see the report.

A useful report says:

- what an attacker can do, and what they need first (a paired device, a client key, access to the relay, the user's computer, a crafted memory ...);
- the steps or a short script to reproduce it;
- the version or commit you tested, and your operating system.

We will confirm that we received it, keep you informed while we work on a fix, and credit you when the fix is published, unless you would rather not be named.

## What is in scope

- The home node: the MCP server, grants, write validation, forgetting, backups and restore, the owner's interface and the desktop app.
- The relay and the encrypted inbox.
- The device SDKs (TypeScript, Python, Dart).

A flaw in the protocol itself, where a node that follows the specification exactly is still unsafe, belongs to the [protocol repository](https://github.com/pai-network/pai-protocol). If you are not sure which repository it belongs to, report it here.

## Supported versions

PAI Protocol 0.1 is a draft and this node is its reference implementation. Fixes go into the `main` branch and the next release. There are no older supported releases yet.
