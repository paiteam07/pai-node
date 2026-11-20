# pai-node

A reference **PAI home node**: an MCP server that holds one person's memory on their own machine and lets the AI clients they choose read it and propose to it, under the grants they give.

It implements the local-MCP part of the **Core node** profile of [PAI Protocol 0.1](https://github.com/paiteam07/pai-protocol) (draft, 2026-11-18). It is a first version: see [What is not implemented](#what-is-not-implemented).

- Six standard tools over MCP stdio: `memory_profile`, `memory_search`, `memory_get`, `memory_propose`, `memory_forget`, `memory_categories`.
- Every write is a proposal. The node checks it and accepts it, holds it for the owner, or quarantines it.
- When something needs the owner, the node asks right in the conversation if the client can show a form (MCP elicitation), and otherwise keeps it in a queue.
- Grants per client, a sensitivity ceiling per grant, and an audit log without content.
- Memory is encrypted at rest. Forgetting erases every version and leaves a tombstone.
- A recovery key and daily encrypted backups, so the memory survives losing the machine.
- An interface in the browser, served to this computer only, for the owner's everyday tasks, in English and Chinese.
- A desktop app that wraps all of it, so the owner installs one thing: the interface in a window, a menu bar item, notifications, and the runtime that assistants start the node with.
- An owner command line for everything the protocol gives only to the owner.

**Status:** pre-release, private. License: Apache-2.0.

**Using it:** the step-by-step guide for owners is [docs/GUIDE.md](docs/GUIDE.md) ([中文](docs/GUIDE.zh-CN.md)). This README is the technical overview.

## Quickstart (about five minutes)

You need Node.js 24 or later. There are no native dependencies to compile.

**1. Build**

```bash
git clone https://github.com/paiteam07/pai-node.git && cd pai-node
```

```bash
npm install && npm run build
```

**2. Create your node**

Either in the browser:

```bash
node dist/cli.js ui
```

This opens the node's interface, which walks you through the same steps as below: creating the node, writing down the recovery key, picking a backup folder and adding an assistant. See [The interface](#the-interface). Or in the terminal:

```bash
node dist/cli.js init
```

This creates `~/.pai-node` (override with `--home` or `PAI_NODE_HOME`). On macOS the database key goes into your login keychain; elsewhere it is a file only you can read. Use `--key-store file` or `--key-store passphrase` to choose.

It also prints your **recovery key**, once: 32 characters in 8 groups of 4. Write it down and keep it away from this computer. Then pick a folder for backups, ideally on another disk or in a synced folder (backups are encrypted):

```bash
node dist/cli.js backup set-folder ~/Documents/pai-backups
```

**3. Add an agent**

```bash
node dist/cli.js agent add --name "My assistant" --preset general
```

The command shows the grants, asks you to confirm, then prints a **client key** (once) and a ready-made MCP launch configuration:

```json
{
  "mcpServers": {
    "pai": {
      "command": "/path/to/node",
      "args": ["/path/to/pai-node/dist/cli.js", "serve"],
      "env": { "PAI_CLIENT_KEY": "paik_…", "PAI_NODE_HOME": "/Users/you/.pai-node" }
    }
  }
}
```

**4. Connect your MCP client**

Paste that `pai` entry into your client's MCP server configuration and restart the client. For clients configured from a command line, the same three parts apply: the command `node /path/to/pai-node/dist/cli.js serve`, and the two environment variables.

The server starts with that one command. It speaks MCP over stdio, so you do not run it yourself: the client launches it.

**5. Try it**

Ask the assistant: *"Call memory_categories and tell me what you may read and write."* Then tell it something durable, such as *"I prefer short answers"*, and ask it to remember that. Check what happened from your side:

```bash
node dist/cli.js memory list
```

```bash
node dist/cli.js queue list
```

```bash
node dist/cli.js audit
```

To teach the agent when and how to use memory, install the standard Skill from the protocol repo (`skill/pai-memory/SKILL.md`) in clients that support Skills. Without it, the tool descriptions carry the two most important rules.

## The interface

```bash
node dist/cli.js ui
```

starts a small web server on this computer and opens it in your browser. It stays up until you press Ctrl-C. Pages:

| Page | What you do there |
|---|---|
| Setup (first run) | Create the node and write down the recovery key, which you then check by typing two of its groups; or restore a backup with your recovery key |
| Overview | How many memories, what waits for you, what to do next, recent activity |
| Review | Approve or reject proposals that wait for you, file one under the suggested category, discard or keep quarantined items, answer requests to forget |
| Memories | Search and read your memories with their history, add one, mark one confirmed, forget one |
| Assistants | Add an assistant from a preset and copy its client key and launch configuration (shown once), add and revoke grants, replace or revoke its key, the two per-assistant switches |
| Activity | The audit log, for everyone or one assistant |
| Backups | Pick the backup folder, back up now, see the backups on disk, check the recovery key you wrote down |

The page notices by itself when an assistant proposes something. Exports, imports and the bridge text are in the command line only, for now.

How it is kept to you:

- **This computer only.** The server listens on `127.0.0.1`. It answers only requests that name it (`127.0.0.1` or `localhost` with its port) in the `Host` header, so a web page that points its own domain at your machine gets nothing.
- **A key that changes every start.** The address the command prints ends in `#token=…`. That part of an address is never sent to a server; the page reads it, removes it from the address bar and sends it in the `Authorization` header. Without it the API answers nothing. To open the browser, the command hands it a file only you can read, so the key does not appear in a process list.
- **No cookies and no CORS.** Another site cannot use your session, send the header, or read an answer. Requests that say they come from another site are refused.
- **Content is text.** What assistants wrote is only ever shown as text. The page has no inline scripts, loads nothing from the network, and is served with a content security policy that forbids both.
- **Nothing leaves.** The page talks only to the node on your computer. PAI runs no server for it.

The default port is 4724, or any free port if that one is taken; `--port N` picks one, `--no-open` only prints the address.

## The desktop app

`desktop/` is the same node as an app (Electron). It adds no logic: it starts the interface above on a free loopback port and shows it in a window.

- **One install.** The app's own binary is the Node runtime. The launch configuration it gives an assistant points at the app (with `ELECTRON_RUN_AS_NODE=1`), so nobody has to install Node or open a terminal. For that reason keep the app in one place: on a Mac it offers to move itself to Applications on first start.
- **Menu bar item.** Shows how many items wait for you and opens the Review page. Closing the window keeps the app there, so daily backups go on; quit from the menu.
- **Notifications** when something new starts to wait for you. They never hold memory content.
- **The page has no Node access** (sandboxed, context-isolated), cannot open windows or navigate away, and may use one permission: copying to the clipboard.
- It uses the same home folder as the command line (`~/.pai-node`, or `PAI_NODE_HOME`), so both work on the same node.

Build and run it (after `npm run build` in this folder):

```bash
cd desktop && npm install
```

```bash
npm start
```

```bash
npm run package
```

`npm run package` writes `desktop/build/out/PAI-<platform>-<arch>/` and, on a Mac, a zip next to it. The Mac build is signed ad hoc, which lets it run on the machine that built it; to give it to someone else it must be signed with a Developer ID and notarized, which is not set up. `npm test` in `desktop/` starts the real app with its window hidden; `PAI_DESKTOP_APP=/path/to/binary npm test` runs the same tests against a packaged app. Only macOS on Apple silicon has been built and run.

## What the owner can do

Run `node dist/cli.js --help` for the full list. In short:

| Task | Command |
|---|---|
| Add an agent, with a preset or explicit grants | `agent add --name NAME [--preset general\|work] [--grant "work.*:read,propose"]` |
| Give or take away access | `grant add <agent> --category FILTER --actions read,propose,forget …`, `grant list`, `grant revoke <id>` |
| Replace or revoke a client key | `agent rotate-key <agent>`, `agent revoke-key <agent>`, `agent remove <agent>` |
| Make every proposal from an agent wait for you | `agent always-ask <agent> on` |
| Stop the node from asking you inside an agent's conversation | `agent confirm-in-chat <agent> off` |
| Review what is waiting | `queue list`, `queue approve <id> [--category C]`, `queue reject <id>` |
| Review the quarantine | `queue release <id>`, `queue discard <id>` |
| Answer an agent's request to forget | `queue forget-approve <request>`, `queue forget-reject <request>` |
| Read, add, confirm and forget memories | `memory list`, `memory show`, `memory history`, `memory add`, `memory confirm`, `memory forget` |
| Export and import | `export --out DIR [--history] [--passphrase-env VAR]`, `import FILE [--trusted]` |
| Text to paste into another assistant | `bridge export --categories "preference.*,profile.*"` |
| See who did what | `audit [--agent <agent>]` |
| Pick the backup folder, back up now, list backups | `backup set-folder DIR`, `backup now`, `backup list` |
| Check the recovery key you wrote down | `recovery verify` |
| Restore a backup on a new machine | `restore FILE --home NEW_HOME` |
| Housekeeping (also runs by itself, at most once a day, when a server starts) | `sweep` |

Things worth knowing:

- **Grants.** A category filter is a path (`schedule.today`), a path and everything below it (`preference.*`), or `*`. `*` never covers `health`, `finance` or `identity`: those must be named. Reading them also needs `--max-sensitivity restricted`. By default an agent reads up to `medium` and its `low` and `medium` proposals are accepted without asking.
- **What an agent reads leaves your machine.** It enters that AI provider's context. The command line says so whenever you create a grant.
- **Exports are plaintext** unless you give a passphrase. The command line warns you and asks before writing one.
- **Changes apply at once.** A revoked grant or key stops working on the agent's next request, with no restart.
- **Confirming in the conversation.** If a proposal has to wait for you, or an agent asks to forget something another source wrote, and the client supports MCP elicitation, you get a yes/no question in that client, quoting the memory and naming where it came from. Yes saves it as confirmed (or forgets it); no deletes the proposal (or keeps the memory); dismissing the question leaves it in the queue, where `queue list` shows it. The question is shown by the client application, so it is trusted as much as that application; the model cannot answer it.

## Recovery key and backups

- **The recovery key is the root of your identity.** It is shown once, at `init`, and the node does not keep it. From it the node derives your identity key and the key that encrypts backups, and keeps those two sealed in its store. Anyone who has the recovery key can read your backups; without it, nobody can restore one, including you. `recovery verify` checks what you wrote down against the node.
- **Backups are written by themselves,** once a day, whenever a server process starts or has been running for a while, to the folder you picked. Each is one file, `pai-backup-<time>.paibak`: a one-line header and an encrypted stream. It holds every memory with its history and tombstones, the waiting proposals and forget requests, your agents and their grants, the audit log and the node's settings. It holds none of the node's keys and no client keys.
- **Backups older than 30 days are deleted,** always keeping the newest, so anything you forget is gone from every backup within 30 days.
- **To restore,** install the node on the new machine and run `restore FILE --home NEW_HOME`. It asks for the recovery key, checks it against the backup before decrypting anything (which also catches typos), and builds a new node. Your agents come back with their grants but without their client keys: give each a new one with `agent rotate-key` and paste it into that client's configuration. Then pick a backup folder again.
- A node created before this feature has no identity: run `recovery setup` once to get its recovery key.

## What is implemented

| Spec | In this version |
|---|---|
| §3 Memory object | All fields; ids; `observed_at` clamp; `derived_from` inheritance; slots, superseding, conflicts, stale writes; owner and agent views; tombstones; history |
| §4 Categories and sensitivity | The 12 core categories and `x.<maker>.*`; floors; restricted categories; the 7 registered slots, validated against the protocol's own schemas |
| §5 MCP interface | The six tools over stdio, with the protocol's tool definitions served as given; per-credential listing; strict arguments; results with `structuredContent` and a text block; the six error codes; limits and rate limiting; in-conversation confirmation through elicitation, with a MAC'd request state bound to the principal and the arguments that expires after 10 minutes; the three `pai://` resources and two prompts |
| §6 Grants | Agents with client keys; the grant object; access evaluation as a union; expiry; revocation on the next request; presets; the audit log |
| §9 Write validation | The four checks; baseline risk rules in English and Chinese; a sensitivity classifier for health, finance and identity; the pending queue and the quarantine with 30-day expiry |
| §10 Export and import | Plaintext export (JSON plus a Markdown copy); passphrase-sealed export; import of a PAI export, trusted or not; the text export of the manual bridge |
| §11 Versioning | Announces `{"version": "0.1", "profiles": []}` under the spec's placeholder `_meta` key |
| §7.1–7.2 Identity and recovery | The recovery key; derivation of the identity key and the backup key; the identity fingerprint and user id |
| §10.3 Backups | The backup file (header plus secretstream); daily backups to the owner's folder; rotation after 30 days; restore with the recovery key |
| §6.4, §9.6 The node's own interface | A command line, and an interface in the browser served to the loopback address only |
| §2.2, §13.3 | Encryption at rest; the key in the platform key store; no content in logs |

## What is not implemented

Stated plainly, so nobody assumes otherwise. This node does **not** yet pass Core node conformance, and it announces no conformance profile.

- **Devices: none of it.** No relay, no encrypted inbox, no pairing, no device or maker-cloud principals, no downlink (upserts, tombstone delivery, grant updates), no acknowledgement tracking. `devices_notified` is always 0. (§7.4, §8) The design for this part is in [docs/DESIGN-devices.md](docs/DESIGN-devices.md).
- **Node certificate and node keys.** The identity key exists but signs nothing yet: there are no node signing or encryption keys, no node certificate, and a restore does not send any device the new certificate and a snapshot. Backups therefore carry `node_cert: null` and no stream state. (§7.1, §7.3 steps 3 to 5)
- **Identity key rotation.** A leaked recovery key cannot be replaced; the spec has no way to do it either. (§7.6)
- **Remote MCP** (the Full profile): no Streamable HTTP, tunnel or OAuth. (§6.8)
- **Change notifications.** No `notifications/tools/list_changed` and no resource subscriptions. Grant changes still apply on the next request. (§5.2.1, §5.9)
- **Manual bridge, import side.** Importing another assistant's memory export (splitting text into statements and suggesting categories) is not built. (§10.4)
- **Near-duplicate detection** across wording or languages. Only exact repeats are recognised. (§3.4)
- **In the interface:** exports, imports, the bridge text and housekeeping are in the command line only. Outside the desktop app there are no notifications, and the interface is up only while the `pai-node ui` command runs.
- **Desktop app distribution.** No Developer ID signature, notarization, installer or automatic updates; no Windows or Linux build has been made or tried.
- **Windows** is untested. The keychain key store is macOS only.

## How it works

- **One process per agent.** Each MCP client launches its own `pai-node serve`, which opens the shared store. The client key in its environment identifies the agent. Grants are read again on every request.
- **Storage.** One SQLite file (`node.db`, Node's built-in SQLite, WAL mode). Each record is sealed with XChaCha20-Poly1305 and bound to its table and row. What stays in plaintext columns is only what the node must index: opaque ids, status, timestamps, the hash of each client key, and a keyed BLAKE2b index of each slot. Categories, keys, content, values, grants, agent names and audit details are inside the sealed records. The index columns are also checked against the sealed record whenever a row is read, so editing the file without the key (moving a grant to another agent, marking a quarantined item accepted, planting a client key hash, changing a slot index) is detected and the call fails with a plain `internal` error. This does not protect against someone who can delete rows or put back an older copy of the whole file.
- **Identity.** The recovery key is 160 random bits. The node derives the Ed25519 identity key and the backup key from it as §7.2 says, and keeps both sealed in the store under the database key; the recovery key itself is never stored.
- **Backup files** follow §10.3: the header line, the 24-byte secretstream header, then length-prefixed chunks of at most 64 KiB, each authenticated together with the header line, the last one tagged final. The plaintext is one JSON document that matches the protocol's `backup-archive.schema.json`. What only this implementation needs (the reasons a proposal waits, forget requests, which versions belong together) sits under `ext["pai-node"]`, which another node ignores. The protocol's backup test vector decodes and restores here.
- **Sealed exports** follow §10.1: Argon2id over the NFC-normalized passphrase, then the XChaCha20-Poly1305 IETF AEAD with the additional data `pai-export-sealed/0.1`. Exports sealed by builds from before the protocol named the cipher (they used `crypto_secretbox`) still open; none are written.
- **Keys.** A random 32-byte database key, kept in the macOS keychain, in a `0600` file, or wrapped under an Argon2id key from a passphrase. In passphrase mode the node runs locked until `PAI_NODE_PASSPHRASE` (or `PAI_NODE_PASSPHRASE_FILE`) is supplied, and every tool answers `node_locked`.
- **Search** is lexical (words, and character pairs for Chinese) and scans the readable memories in memory. That suits a personal store; there are no embeddings.
- **Risk rules and the classifier** are heuristics (`src/risk.ts`, `src/classifier.ts`). They pass the protocol's conformance corpus. They read the content and everything in `value` (strings, keys, numbers, and text assembled from a key with its value, from arrays and across line breaks) with accents dropped, compatibility forms folded and invisible characters removed, and they run before the write transaction opens, so a slow input cannot hold up other clients. Look-alike letters from other scripts and small capitals are not folded. Notes and lists inside `value` are treated more leniently than `content`: "Call mum" in a to-do list is accepted, while a task that would have an agent spend money or send data ("Pay rent", "Buy milk") is held, like any instruction. They will have false positives, which land in the queue or the quarantine for you to review, and they are not a guarantee against a determined attacker.
- **MCP versions.** Built on the official MCP TypeScript SDK v2. Clients on MCP 2026-07-28 and clients using the 2025 handshake get the same tool definitions, exactly as the protocol gives them, and the same `structuredContent`.

## The protocol files

Nothing from the protocol is retyped here. `scripts/sync-protocol.mjs` copies the tool definitions, schemas, conformance corpus and test vectors from a commit of the protocol repo into `protocol/`, parses the category and slot tables out of the spec text, and records the commit and a hash of every file in `protocol/SOURCE.json`. `npm run build` re-runs it when the protocol repo is checked out next to this one (or at `PAI_PROTOCOL_DIR`), and otherwise verifies the copy.

Where the spec was ambiguous, contradictory or silent, this node takes the most conservative reading and records the question in [SPEC-QUESTIONS.md](SPEC-QUESTIONS.md).

## Development

```bash
npm test
```

```bash
npm run typecheck
```

The tests need no build: Node runs the TypeScript sources directly.

| Test file | Covers |
|---|---|
| `test/corpus.test.ts` | The write-validation corpus, every case, in English and Chinese |
| `test/tools.test.ts` | Each of the six tools: behavior, limits, arguments and errors |
| `test/access.test.ts` | Listing per credential; calls without a grant; `not_found` never reveals a memory; revocation on the next call; restricted categories |
| `test/forget.test.ts` | Forgetting, tombstones, the bulk limit, history |
| `test/export.test.ts` | Export against the export schema; export then import round trips; sealed exports; the bridge text |
| `test/confirm.test.ts` | In-conversation confirmation: every answer, when the node does not ask, and the request state (tampering, expiry, binding) |
| `test/owner.test.ts` | The queues, grants, the audit log, housekeeping |
| `test/review.test.ts` | Regression tests for the defects three independent reviews found: risk-rule bypasses and false positives, slow patterns, unreadable timestamps, acceptance races and replayed answers, leaks about unreadable memories, edits to the database file, older stores, unbound backup headers, failed restores |
| `test/store.test.ts` | Encryption at rest, the key stores, the locked node |
| `test/backup.test.ts` | The recovery key and its derivations; the backup file and what it holds; damaged files; daily backups and rotation; restore |
| `test/vectors.test.ts` | The protocol's test vectors: the recovery key derivation, a sealed export, a backup file; the archive against the protocol's schema |
| `test/mcp.test.ts` | End to end over stdio with the official MCP client, on 2026-07-28 and through the 2025 handshake, including elicitation on both |
| `test/cli.test.ts` | The owner command line |
| `desktop/test/app.test.mjs` (run in `desktop/`) | The desktop app, started for real: the setup screen in a page without Node access, the launch configuration as a working MCP server, the count and the notification when something starts to wait |
| `test/ui.test.ts` | The interface: the token, the `Host` and origin checks, no CORS and no cookies, the page's content security policy; then every owner task through its API, next to an agent process on the same home |

Every tool result and error in the tests is validated against that tool's own output schema.

Layout: `src/node.ts` holds the protocol rules, `src/owner.ts` the owner-only operations, `src/server.ts` the MCP wiring, `src/store.ts` and `src/keystore.ts` storage and keys, `src/identity.ts` and `src/backup.ts` the recovery key and backups, `src/cli.ts` the command line, `src/ui.ts` the interface's server and API. The page itself is `ui/` (plain HTML, CSS and JavaScript modules, no build step).

## License

Apache-2.0. See [LICENSE](LICENSE).
