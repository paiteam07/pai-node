# pai-node

A reference **PAI home node**: an MCP server that holds one person's memory on their own machine and lets the AI clients they choose read it and propose to it, under the grants they give.

It implements most of the **Core node** profile of [PAI Protocol 0.1](https://github.com/paiteam07/pai-protocol) (draft; this version follows protocol commit `4a2acec`): local MCP for AI apps on the same computer, and pairing and the encrypted inbox for AI hardware and maker clouds. The repository also holds a reference **relay** and **device SDKs** in TypeScript, Python and Dart, with a simulated device. It is a first version: see [What is not implemented](#what-is-not-implemented).

- Six standard tools over MCP stdio: `memory_profile`, `memory_search`, `memory_get`, `memory_propose`, `memory_forget`, `memory_categories`.
- Every write is a proposal. The node checks it and accepts it, holds it for the owner, or quarantines it. Each grant says up to which sensitivity a source may save without asking.
- When something needs the owner, the node asks right in the conversation if the client can show a form (MCP elicitation), and otherwise keeps it in a queue.
- Grants per client, a sensitivity ceiling per grant, and an audit log without content.
- Memory is encrypted at rest. Forgetting erases every version and leaves a tombstone.
- A recovery key that the node does not keep, and encrypted backups: one a day, and one within minutes of a change a restore must not lose. A restore shows a plan first, and never brings back what was forgotten later.
- An interface in the browser, served to this computer only, for the owner's everyday tasks, in English and Chinese.
- A desktop app that wraps all of it, so the owner installs one thing: the interface in a window, a menu bar item, notifications, and the runtime that assistants start the node with.
- Devices and maker clouds pair by QR code or by a typed code, and exchange sealed, signed messages with the node through a relay that sees only ciphertext. Forgetting reaches them, and the node shows, for each device, how many deletions it has not confirmed yet, and for each removed device whether it confirmed deleting everything.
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

It also prints your **recovery key**, once: 32 characters in 8 groups of 4. Write it down and keep it away from this computer. The node does not keep it. You enter it again to restore a backup, to change the relay, and to replace the node's own keys.

The node gets its first certificate and its relay at this step. The relay is the one given with `--relay URL`, else the one in `PAI_DEFAULT_RELAY`, else a built-in default address. That default is a placeholder: no relay runs there yet. This only matters once you pair devices.

Then pick a folder for backups, ideally on another disk or in a synced folder (backups are encrypted):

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
| Setup (first run) | Create the node and write down the recovery key, which you then check by typing two of its groups; or restore from a backup folder with your recovery key, after reading what the restore will do |
| Overview | How many memories, what waits for you, what to do next, recent activity |
| Review | Approve or reject proposals that wait for you, file one under the suggested category, discard or keep quarantined items, answer requests to forget |
| Memories | Search and read your memories with their history, add one, mark one confirmed, forget one; see the memories that say they were derived from one you have forgotten |
| Assistants | Add an assistant from a preset and copy its client key and launch configuration (shown once), add and revoke grants, replace or revoke its key, the two per-assistant switches |
| Activity | The audit log, for everyone or one assistant |
| Devices | See or change the relay (another relay needs the recovery key), add a device by QR code or typed code, answer pairing requests, see each device's grants and what it has not confirmed deleting, remove a device, see whether a removed device confirmed |
| Backups | Pick the backup folder, back up now, see the backups on disk, check the recovery key you wrote down |

The page notices by itself when an assistant proposes something. If the node finds that another node has replaced it, every page says so. Exports, imports, the bridge text and replacing the node's own keys are in the command line only, for now.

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

`npm run package` writes `desktop/build/out/PAI-<platform>-<arch>/` and, on a Mac, a zip next to it. On a Mac the app is signed in one of two ways:

- **Ad hoc** (the default). Every program in the bundle is signed without a certificate, under the hardened runtime. The app runs on the Mac that built it and on no other.
- **Developer ID**, for a build to hand out. It needs an Apple Developer account, and two things on the Mac that builds:
  1. a "Developer ID Application" certificate in the keychain (Xcode: Settings, Accounts, Manage Certificates; or, from a certificate signing request made in Keychain Access on that Mac, on the Apple developer website);
  2. a notarytool profile in the keychain, made once with `xcrun notarytool store-credentials pai-notary` (it asks for the Apple ID, the team id and an app-specific password, and keeps them in the keychain).

  Then:

  ```bash
  cd desktop
  PAI_SIGN_IDENTITY="Developer ID Application: ..." PAI_NOTARY_PROFILE=pai-notary npm run package
  npm run check-download
  ```

  The identity is the full name `security find-identity -v -p codesigning` prints, or its 40-character hash. Both values are read from the environment and kept out of the repository and out of the script's messages: the name holds a person's or a company's name and team id. (The name is, by design, in the signature of every file that is handed out.) The build needs a network connection (Apple's timestamp and notary services) and empties `desktop/build/` first. The first time the key is used, macOS asks for access to it: choose "Always Allow", or it asks again for each of the 23 signatures. The script checks both values before it builds anything, signs every program and library from the inside out with the hardened runtime and a secure timestamp, sends the app to Apple's notary service and waits, staples the ticket to the app, and writes a zip and a disk image (`PAI-<version>-mac-<arch>.dmg`, with a link to Applications). The disk image is signed, notarized and stapled too.

`npm run check-download` unpacks what was built into a temporary folder, marks the copies as downloaded by a browser, and asks macOS whether it would open them: signatures, hardened runtime, the stapled ticket, and Gatekeeper's assessment of the zip, the disk image and the app inside it, for every program and library in the bundle. It does not open the app by a double click, and it runs on the Mac that built it: a first open on another Mac, an older macOS, or without a network is not shown by it. It also runs the app's binary as Node, which is how AI clients start the memory server; that is why the build keeps Electron's run-as-Node switch. The one entitlement the app holds is `com.apple.security.cs.allow-jit` (`desktop/entitlements.mac.plist`); the ad hoc build adds `disable-library-validation`, which a signature without a team needs to load its own framework.

`npm test` in `desktop/` starts the real app with its window hidden; `PAI_DESKTOP_APP=/path/to/binary npm test` runs the same tests against a packaged app.

Before signing, the script turns off the Electron switches the app does not need: Node options from the environment, the debugger flags, and extra rights for `file:` pages. Running as Node stays on, because that is how the memory server is started. It means that any program on the Mac can run JavaScript with the app's binary, as it can with any Node. The node's database key in the keychain is not protected by the app's signature either way: it is stored through `/usr/bin/security`, so programs of the same user can read it, exactly as before the app was signed.

The build is for the architecture of the Mac that builds it (Apple silicon so far). The node has no native dependencies, so an Intel or universal build needs only the other architecture asked of the packager and a test on such a Mac; it has not been made.

## Devices, the relay and the device SDK

AI hardware does not connect over the home network. The node and each device have an inbox on a **relay**, and both sides only make outgoing HTTPS requests (spec chapter 8). The design, and where a maker should put the PAI end point (its cloud, its phone app, or the hardware), is in [docs/DESIGN-devices.md](docs/DESIGN-devices.md).

**For makers:** how to connect a product is in [docs/INTEGRATING.md](docs/INTEGRATING.md) ([中文](docs/INTEGRATING.zh-CN.md)).

These parts are in this repository:

| Part | Where | Run it |
|---|---|---|
| Node side: node keys and certificate, pairing, streams, the Devices page | `src/link/` | Part of the node. Devices sync while the interface, the desktop app or `node dist/cli.js run` is running. A server that an AI client started (`serve`) also passes messages on, every few seconds, when none of those is running. |
| Relay | `src/relay/` | `node dist/relay/cli.js --data relay.db --port 4725`. It speaks plain HTTP; put a TLS terminator in front. |
| Device SDK (TypeScript) and a simulated device | `src/device/` | `node dist/device/sim.js --state ring.json pair --qr "pai-pair:…" --ask "schedule.*:read,propose"` |
| Device SDK (Python) | `sdk/python/` | `pip install -e sdk/python`; see its [README](sdk/python/README.md) |
| Device SDK (Dart, for Flutter apps) | `sdk/dart/` | A path dependency for now; see its [README](sdk/dart/README.md) |

**See all of it work on this computer**, with nothing leaving it:

```bash
npm run build
npm run demo:devices
```

That starts a relay on a loopback port, creates a node in a throwaway folder, connects an AI app over stdio, pairs a wearable's phone app by QR code and a maker's cloud by typed code, and then shows a memory travelling between them, a sensitive proposal waiting for the owner, forgetting confirmed on both devices, a revoked grant and an unpairing. It checks what it shows and fails otherwise.

**By hand**, with a relay on this computer. It takes three terminals; set the two variables in each. The commands below use the built files; `pai-node`, `pai-relay` and `pai-device-sim` are the same programs once the package is linked or installed.

```bash
export PAI_RELAY_DEV_MAP="https://relay.pai.test=http://127.0.0.1:4725"   # test only: see below
export PAI_NODE_HOME=/tmp/pai-node-home                                   # a throwaway node
```

Terminal 1, the relay:

```bash
node dist/relay/cli.js --data /tmp/pai-relay.db --port 4725
```

Terminal 2, the node, kept running so that devices stay in sync:

```bash
node dist/cli.js init --key-store file --relay https://relay.pai.test && node dist/cli.js run
```

Terminal 3, the owner and the device in turn:

```bash
node dist/cli.js device invite --no-wait        # prints the pairing text and the invitation id
node dist/device/sim.js --state /tmp/ring.json pair --qr "pai-pair:…" --ask "preference.*:read"
node dist/cli.js device requests                # the request, once the node has fetched it
node dist/cli.js device approve <invite-id> --yes
node dist/device/sim.js --state /tmp/ring.json wait
```

The relay is named at `init`, because the node's first certificate carries it. `device requests` shows each entry a device asks for with its ceiling ("up to medium" unless the device names another level). `device approve` gives what was asked; with `--grant` it can only narrow.

A relay address is always `https`. `PAI_RELAY_DEV_MAP` maps such an address to plain HTTP on a loopback address for a relay under test, and to nothing else.

**There is no public relay yet.** A node set up without `--relay` and without `PAI_DEFAULT_RELAY` names a placeholder address (`DEFAULT_RELAY` in `src/certificate.ts`) where nothing runs. The spec puts pairing-code drops on the PAI default relay; until one exists, the drop goes to the relay in `PAI_DEFAULT_RELAY`, and without it to the node's own relay, and a device pairing by code has to be given that address.

**Changing the relay** (`relay set` with another address) needs the recovery key, because it needs a new certificate. It works only while no device is paired: see [What is not implemented](#what-is-not-implemented).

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
| List memories derived from one you have forgotten | `memory derived` |
| Export and import | `export --out DIR [--history] [--passphrase-env VAR]`, `import FILE [--trusted]` |
| Text to paste into another assistant | `bridge export --categories "preference.*,profile.*"` |
| See who did what | `audit [--agent <agent>]` |
| Pick the backup folder, back up now, list backups | `backup set-folder DIR`, `backup now`, `backup list` |
| Check the recovery key you wrote down | `recovery verify` |
| Restore on a new machine: the plan is shown, then applied | `restore FOLDER_OR_FILE --home NEW_HOME [--backup FILE] [--exclude FILE] [--stolen] [--keep ID] [--remove-device ID] [--accept-unreadable] [--backup-dir DIR] [--yes]` |
| Show or change the relay (another relay needs the recovery key) | `relay show`, `relay set URL` |
| Replace the node's own keys (needs the recovery key) | `node rotate-keys` |
| Pair, list and remove devices | `device invite [--code]`, `device requests`, `device approve <invite-id>`, `device decline <invite-id>`, `device list`, `device remove <device-id>` |
| Keep devices in sync without the interface | `run` |
| Housekeeping (also runs by itself, at most once a day, while a server runs) | `sweep` |

Things worth knowing:

- **Grants.** A category filter is a path (`schedule.today`), a path and everything below it (`preference.*`), or `*`. `*` never covers `health`, `finance` or `identity`: those must be named. Reading them also needs `--max-sensitivity restricted`. By default an agent reads up to `medium` and its `low` and `medium` proposals are accepted without asking. `--auto-accept` sets that second level for a grant; a proposal above it waits for you (reason `above_auto_accept`, or `high_sensitivity` or `restricted_category` for those levels).
- **What an agent reads leaves your machine.** It enters that AI provider's context. The command line says so whenever you create a grant.
- **Exports are plaintext** unless you give a passphrase. The command line warns you and asks before writing one.
- **Inferred memories.** A proposal that names, in `derived_from`, a memory of another source that you have not confirmed, or one its proposer cannot read, waits for you (reason `derived`).
- **Reading back.** A source can read what it wrote itself through `memory_get` and `memory_forget` only. Search, the profile and what a device receives follow its read grants alone.
- **Changes apply at once.** A revoked grant or key stops working on the agent's next request, with no restart.
- **Confirming in the conversation.** If a proposal has to wait for you, or an agent asks to forget something another source wrote, and the client supports MCP elicitation, you get a yes/no question in that client, quoting the memory and naming where it came from. Yes saves it as confirmed (or forgets it); no deletes the proposal (or keeps the memory); dismissing the question leaves it in the queue, where `queue list` shows it. The question is shown by the client application, so it is trusted as much as that application; the model cannot answer it.

## Recovery key and backups

- **The recovery key is the root of your identity.** It is shown once, at `init`, and the node keeps neither it nor the identity key. The node keeps the identity's public key, its own keys, its certificate, and the backup key that belongs to that certificate. `recovery verify` checks what you wrote down against the node.
- **When you enter it again.** To restore a backup, to change to another relay (`relay set`), and to replace the node's own keys (`node rotate-keys`). Each of these needs a new node certificate, and only the recovery key can sign one. The key is used and erased. Type it at the prompt, or name an environment variable that holds it with `--recovery-key-env VAR`.
- **Anyone who has the recovery key** can read your backups and take over your identity. Without it nobody can restore a backup, including you.
- **Backups are written by themselves** to the folder you picked: one a day, and one within ten minutes after a memory is forgotten, a grant is created, changed or revoked, an agent or device is added or removed, or the node gets a new certificate. A process that keeps the node open checks once a minute, and every owner command writes a due backup before it ends. `status` says when a change is still waiting to be backed up.
- **The file.** Each backup is one file, `pai-backup-<time>.paibak`: a one-line header and an encrypted stream. The header names the certificate the backup was written under (`seq`) and carries the identity's signature over that number (`seq_sig`). Each certificate has its own backup key. A backup holds every memory with its history and tombstones, the waiting proposals and forget requests, your agents and their grants, the audit log and the node's settings. It also holds the paired devices with their public keys and inbox ids, the stream positions, the answers the node gave devices in the past 30 days and the node certificate. It holds no private keys of any kind, not the recovery key, and no client keys.
- **Backups in the old format are refused.** Files written before this version (no `seq` in the header) cannot be restored any more. A restore names them as ignored.
- **Backups older than 30 days are deleted,** always keeping the newest, so anything you forget is gone from every backup within 30 days.
- **Only one node writes.** Before each backup, and once a minute while it runs, the node reads the headers in its backup folder. If one with a valid signature names a newer certificate than its own, another node has replaced it. The node then stops for good: it answers every tool call with an error, serves no devices, writes no backups, and says so in every command and on every page of the interface.
- **To restore,** install the node on the new machine and run `restore FOLDER --home NEW_HOME` (one backup file works too, and stands for picking it in its folder). It asks for the recovery key and checks it against the headers before decrypting anything, which also catches typos. Then it shows the plan:
  - which backup is restored. The newest readable one is the default; `--backup FILE` picks another, `--exclude FILE` leaves one out altogether;
  - what newer backups in the folder make it forget, remove or narrow. A restore never brings back a memory, a grant, an agent or a device that a newer backup records as gone;
  - which devices are reconnected, which are told to unpair, which were paired after the chosen backup and must be paired again, and which are flagged because their keys differ between backups without a key update the device signed. `--remove-device ID` does not reconnect a device: it is told to unpair;
  - a newer backup that cannot be read. Its removals cannot be carried over, so the restore stops unless you confirm (`--accept-unreadable`) or exclude the file.

  In a terminal it then asks before it restores; `--yes` skips the questions. `--backup-dir DIR` sets the new node's backup folder, and its first backup is written there at once.
- **After a theft,** add `--stolen`. The backups under the newest certificate may then have been written by whoever has the old computer. The newest backup under an earlier certificate is offered first, if there is one. What only the stolen node's backups would remove is shown, and `--keep ID` leaves an item out.
- **After a restore** the node has new keys, a new inbox and a new certificate. Your agents come back with their grants but without their client keys: give each a new one with `agent rotate-key` and paste it into that client's configuration. If the old computer may still run, give the new node the same backup folder: the old node stops when it sees the new node's first backup there.
- **Older homes.** A home created before this version still held the identity key. On its first start with this version the node uses it one last time, to make what this version needs, and erases it. A node created before recovery keys existed has no identity: run `recovery setup` once (`--relay URL` names its relay).

## What is implemented

| Spec | In this version |
|---|---|
| §3 Memory object | All fields; ids; `observed_at` clamp; `derived_from` inheritance, and the rule that trust does not pass through inference; slots, superseding, conflicts, stale writes; owner and agent views; tombstones; history; forgetting that also clears the erased data from the database's write-ahead log; the list of memories derived from a forgotten one |
| §4 Categories and sensitivity | The 12 core categories and `x.<maker>.*`; floors; restricted categories; the 7 registered slots, validated against the protocol's own schemas |
| §5 MCP interface | The six tools over stdio, with the protocol's tool definitions served as given; per-credential listing (`memory_get` also for a source that may only propose, which gets the status of its own waiting proposal); strict arguments; results with `structuredContent` and a text block; the six error codes a node returns; limits, with `value` at most 4,096 bytes of JSON and 8 levels, and rate limiting; in-conversation confirmation through elicitation, with a MAC'd request state bound to the principal and the arguments that expires after 10 minutes; the three `pai://` resources and two prompts |
| §6 Grants | Agents with client keys, and devices and maker clouds with signing keys; the grant object; access evaluation as a union; read-back through `memory_get` and `memory_forget` only; the auto-accept level of a grant; expiry; revocation on the next request; presets; the audit log |
| §9 Write validation | The four checks, with check 4 in the spec's order (classification, `derived`, the auto-accept level, owner review); duplicates that end validation early and count only against a memory the caller may read; baseline risk rules in English and Chinese; a sensitivity classifier for health, finance and identity; the pending queue and the quarantine with 30-day expiry |
| §10 Export and import | Plaintext export (JSON plus a Markdown copy); passphrase-sealed export; import of a PAI export, trusted or not; the text export of the manual bridge |
| §11 Versioning | Announces `{"version": "0.1", "profiles": []}` under the spec's placeholder `_meta` key |
| §7.1–7.2 Identity and recovery | The recovery key; derivation of the identity key and of one backup key per certificate; the identity fingerprint and user id; a certificate and a relay from setup; nothing derived from the recovery key is kept except the current backup key and its `seq_sig`; the one-time migration of a home that still held the identity key |
| §10.3 Backups | The backup file (header with `seq` and `seq_sig`, plus secretstream); daily backups, and one within 10 minutes of a change a restore must not lose; rotation after 30 days; a node that stops when the folder holds a signed backup under a newer certificate; restore as a reviewed plan: choosing and excluding backups, carrying over what newer backups forgot, removed or narrowed, an unreadable newer backup, the device check, and the theft case |
| §6.4, §9.6 The node's own interface | A command line, and an interface in the browser served to the loopback address only |
| §2.2, §13.3 | Encryption at rest; the key in the platform key store; no content in logs |
| §7.1, §7.3, §7.6 Node keys and certificate | Node signing and encryption keys; the certificate signed by the identity key, with a `seq` that follows the clock; after a restore, new keys, a new inbox and a higher certificate, sent to every device with a snapshot and sent again every 7 days until the device answers; node key rotation with the recovery key, after which the old inbox is deleted once every device has switched or after 30 days; unpairing with the device's acknowledgement, awaited for 30 days |
| §7.4 Pairing | Invitations by QR text and by 12-character code (Argon2id drop); a pairing inbox with its own key per invitation; requests checked by MAC and signature and by arrival time; one request per invitation; requests that name a ceiling per entry; approval within what was asked, the ceiling included; device names shown as quoted values; confirmation bound to the request; decline with a MAC; expiry |
| §8 Inbox, node side | Envelopes in four lengths; signed stream messages; downlink (`snapshot` in parts, `upsert`, `tombstone` for every removal from a cache, `grant_update` with `purge`, `result`, `unpaired`, and `checkpoint` after 24 hours of nothing else); uplink (`propose`, `forget`, `ack`, `resync`) with ordering, buffering and the 24-hour gap rule; answers kept by message id for 31 days, so a repeated request gets its stored answer again and is never applied twice; a late `forget` that waits for the owner; requests older than 30 days refused; acknowledgement tracking |
| §8.2 Relay profile | The eight requests, signed requests, the four envelope lengths, retention, drops handed out once, rate limits, `listen` as server-sent events |
| §2.4, §12.1 Device profile | The SDKs (TypeScript, Python and Dart): pairing by QR text, whether the device or its maker's app scans it, and by typed code; streams, starting streams again under a new node key, the cache rules with the 7-day limit on a cache that hears nothing from the node, acting on `unpaired` and acknowledging it, and what the product must delete from its own copies |

## What is not implemented

Stated plainly, so nobody assumes otherwise. This node does **not** yet pass Core node conformance, and it announces no conformance profile.

- **Not a conformance claim.** The behaviour tests here cover the Access, Forgetting, Inbox, Pairing and Portability areas of §12.2, but the protocol's own suite does not exist yet. The node and the relay have not been checked against a second implementation of either. The Device profile has three here, in TypeScript, Python and Dart, and they are checked against each other. The node announces no conformance profile.
- **Device key updates and relay changes.** A device's `key_update` is not accepted. Because a device answers a change of relays with a `key_update`, the relay cannot be changed while devices are paired: `relay set` refuses, and the devices have to be removed first. The node does rotate its own keys (`node rotate-keys`). (§7.6, §8.7)
- **Device Passport.** The field is carried and ignored: no device is shown as verified. (§7.4)
- **Limits of what the node can know about a device.** A copy counts as outstanding until the device acknowledges the message that withdrew it, and an unacknowledged state is sent again after 6 hours, a day, then every 3 days. `unpaired` is sent once, and the node waits 30 days for its acknowledgement. A device that follows the protocol stops using its cache 7 days after it last heard from the node, so a relay that withholds everything delays a deletion by at most that. A device that ignores the protocol cannot be detected.
- **A removed device still knows the node's inbox.** What it sends is dropped and logged in aggregate; the node does not change its inbox. (H26)
- **Pairing protects against a relay, not against someone who sees the code.** Whoever scans the QR code first can send the request; the owner sees only what the device says about itself. The protocol has this as an open question.
- **The SDK's relay check is by name.** A maker's cloud that accepts invitations from users should pass its own rule (`allowRelay`) or resolve and check addresses itself.
- **The device bridge** for AI apps on a second computer. (§5.11)
- **A public relay.** None is operated yet, and the default relay address in the code is a placeholder. See the section on devices for what that means for setup and for pairing by code.
- **SDKs for native phone apps and microcontrollers.** The device SDKs are TypeScript and Python, for a service on a server, and Dart, for Flutter apps. The Dart SDK has been run on the Dart VM only, not yet inside an app on a phone. Kotlin, Swift and C do not exist.
- **Identity key rotation.** A leaked recovery key cannot be replaced; the spec has no way to do it either. (§7.6)
- **A stopped node stays stopped.** A node that found a backup under a newer certificate has no command to start serving again. The way back is a restore into a new home.
- **Remote MCP** (the Full profile): no Streamable HTTP, tunnel or OAuth. (§6.8)
- **Change notifications.** No `notifications/tools/list_changed` and no resource subscriptions. Grant changes still apply on the next request. (§5.2.1, §5.9)
- **Manual bridge, import side.** Importing another assistant's memory export (splitting text into statements and suggesting categories) is not built. (§10.4)
- **Near-duplicate detection** across wording or languages. Only exact repeats are recognised. (§3.4)
- **In the interface:** exports, imports, the bridge text, housekeeping and replacing the node's own keys are in the command line only. Setup in the interface has no field for the relay: it takes `PAI_DEFAULT_RELAY` or the placeholder, and the Devices page changes it afterwards. On the Devices page, a forgotten memory's "deleted on n of m devices" is shown per device as a count, not per memory. Outside the desktop app there are no notifications, and the interface is up only while the `pai-node ui` command runs.
- **Desktop app distribution.** A Developer ID signed, notarized build with a disk image is made by `npm run package` (see "The desktop app" above) and was made and checked on 2026-11-27 for Apple silicon. The built files are not in the repository and are not hosted anywhere yet. There is no automatic update, and no Windows, Linux or Intel Mac build has been made or tried.
- **Windows** is untested. The keychain key store is macOS only.

## How it works

- **One process per agent.** Each MCP client launches its own `pai-node serve`, which opens the shared store. The client key in its environment identifies the agent. Grants are read again on every request. Each such process also does the housekeeping once a minute (a due backup, and the check for a node that replaced this one) and passes on what waits for devices every few seconds, unless the interface or `pai-node run` already holds the link.
- **Storage.** One SQLite file (`node.db`, Node's built-in SQLite, WAL mode). Each record is sealed with XChaCha20-Poly1305 and bound to its table and row. What stays in plaintext columns is only what the node must index: opaque ids, status, timestamps, the hash of each client key, and a keyed BLAKE2b index of each slot. Categories, keys, content, values, grants, agent names and audit details are inside the sealed records. The index columns are also checked against the sealed record whenever a row is read, so editing the file without the key (moving a grant to another agent, marking a quarantined item accepted, planting a client key hash, changing a slot index) is detected and the call fails with a plain `internal` error. This does not protect against someone who can delete rows or put back an older copy of the whole file.
- **Identity.** The recovery key is 160 random bits. Whenever a certificate has to be signed (setup, restore, relay change, node key rotation) the node derives the Ed25519 identity key from it as §7.2 says, signs the certificate and the `seq_sig` for its backups, derives the backup key of that certificate, and erases the rest. What stays in the store, sealed under the database key: the identity's public key, the node's own keys, the certificate, and that one backup key with its `seq_sig`. A certificate's `seq` is the larger of the previous one plus 1 and the time in Unix seconds.
- **Backup files** follow §10.3: the header line (`format`, `v`, `fp`, `seq`, `seq_sig`, `created_at`), the 24-byte secretstream header, then length-prefixed chunks of at most 64 KiB, each authenticated together with the header line, the last one tagged final. The plaintext is one JSON document that matches the protocol's `backup-archive.schema.json`. A header whose `seq` differs from the archive's certificate is rejected. What only this implementation needs (the reasons a proposal waits, forget requests, which versions belong together, when each device was last heard from) sits under `ext["pai-node"]`, which another node ignores. The protocol's backup test vector decodes and restores here.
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
| `test/lifecycle.test.ts` | The certificate's `seq`; what the node keeps of the recovery key; the one-time migration of a home that still held the identity key; backups within minutes of a change, whichever process made it; a node that stops when another has replaced it |
| `test/restore.test.ts` | The restore plan: which backup, forgetting and removals carried over from newer backups, a newer backup that cannot be read, a stolen node, the restored node's certificate, the errors a restore reports |
| `test/write-rules.test.ts` | Check 4 in the spec's order and its reasons; `derived`; duplicates; read-back; the limits on `value`; who may forget what; physical erasing; trusted and untrusted imports; sealed-export limits; the profile summary |
| `test/vectors.test.ts` | The protocol's test vectors: the recovery key derivation, a sealed export, a backup file; the archive against the protocol's schema |
| `test/wire.test.ts` | Canonical JSON against RFC 8785, base32, envelopes, signatures, relay request signing, relay addresses, the protocol's pairing vectors, pairing objects and what makes each fail |
| `test/relay.test.ts` | The relay over real HTTP: who may do what, envelope lengths, `listen`, drops, retention, limits |
| `test/link.test.ts` | Pairing end to end with a node, a relay and SDK devices: both paths, one request per invitation, late requests, approval within what was asked, unanswered requests, one worker at a time |
| `test/streams.test.ts` | Downlink, superseded versions, restricted categories, generic source names, multi-part snapshots; forgetting with confirmations; uplink ordering, gaps and bad input; lost messages in both directions; grants and unpairing; replayed and forged messages from a relay |
| `test/link-rules.test.ts` | Answers kept by message id; late and too-old messages; `checkpoint`; `tombstone` for every removal; unpairing and its acknowledgement; ceilings in pairing requests; the node's old keys and old inbox |
| `test/device-rules.test.ts` | The TypeScript device SDK: cache freshness and `checkpoint`, the resend schedule, `unpaired` with its acknowledgement, ceilings in pairing, the nesting limit |
| `test/serve-link.test.ts` | A server started by an AI client passes a forget on to devices by itself; the command line shows what a pairing request asks for and whether a removed device confirmed |
| `test/review-link.test.ts` | Regression tests for the defects an independent review of this part found: a pairing key that cannot be sealed to, one inbox holding back all others, lost revocations, deletions reported to the product at most once, content traces and edits in the record of what was sent, unbounded tables and logs, unanswered requests, device-supplied text |
| `sdk/dart/test/` (run there, see its README) | The Dart SDK: every answer of its wire layer against what this implementation computes (`scripts/make-sdk-vectors.mjs`), the same device tests as the Python SDK, and three runs against this node and relay as separate processes |
| `sdk/python/tests/` (run there, see its README) | The Python SDK: the protocol's vectors, the device's rules, and three runs against this node and relay as separate processes |
| `test/restore-link.test.ts` | Restoring on a new machine with devices: they follow the new certificate without pairing again; certificates for another identity are not taken over |
| `test/mcp.test.ts` | End to end over stdio with the official MCP client, on 2026-07-28 and through the 2025 handshake, including elicitation on both |
| `test/cli.test.ts` | The owner command line |
| `desktop/test/app.test.mjs` (run in `desktop/`) | The desktop app, started for real: the setup screen in a page without Node access, the launch configuration as a working MCP server, the count and the notification when something starts to wait |
| `test/ui.test.ts` | The interface: the token, the `Host` and origin checks, no CORS and no cookies, the page's content security policy; then every owner task through its API, next to an agent process on the same home |

Every tool result and error in the tests is validated against that tool's own output schema. At protocol commit `4a2acec`, `npm test` runs 464 tests in 121 suites.

Layout: `src/node.ts` holds the protocol rules, `src/owner.ts` the owner-only operations, `src/server.ts` the MCP wiring, `src/store.ts` and `src/keystore.ts` storage and keys, `src/identity.ts`, `src/certificate.ts` and `src/backup.ts` the recovery key, the node certificate and backups, `src/restore.ts` the restore plan, `src/app.ts` creating, opening and restoring a node, `src/link/` devices, `src/cli.ts` the command line, `src/ui.ts` the interface's server and API. The page itself is `ui/` (plain HTML, CSS and JavaScript modules, no build step).

## License

Apache-2.0. See [LICENSE](LICENSE).
