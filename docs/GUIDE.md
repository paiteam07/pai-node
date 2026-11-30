# PAI home node: user guide

For pai-node 0.1.0 (PAI Protocol 0.1). 中文版: [GUIDE.zh-CN.md](GUIDE.zh-CN.md)

This guide is for the owner of the node: you. It follows the order in which you will do things: install, create the node, connect AI assistants, daily use, backups and moving to a new computer.

## Contents

1. [Three things to know first](#1-three-things-to-know-first)
2. [Install](#2-install)
3. [Create the node and the recovery key](#3-create-the-node-and-the-recovery-key)
4. [Set up backups](#4-set-up-backups)
5. [Add an assistant and connect an AI client](#5-add-an-assistant-and-connect-an-ai-client)
6. [Daily use](#6-daily-use)
7. [The Review page](#7-the-review-page)
8. [Manage memories](#8-manage-memories)
9. [Manage assistants and grants](#9-manage-assistants-and-grants)
10. [Activity](#10-activity)
11. [A new or lost computer: restore](#11-a-new-or-lost-computer-restore)
12. [Export, import and taking memory to another assistant](#12-export-import-and-taking-memory-to-another-assistant)
13. [Passphrase mode](#13-passphrase-mode)
14. [When something goes wrong](#14-when-something-goes-wrong)
15. [What it cannot do yet](#15-what-it-cannot-do-yet)
16. [Command reference](#16-command-reference)
17. [Devices: AI hardware and maker clouds (for testing)](#17-devices-ai-hardware-and-maker-clouds-for-testing)

---

## 1. Three things to know first

**What the node is.** A program on your own computer that holds memories about you. An AI assistant that wants to remember or look up something about you goes through it. There is no account, nothing to sign in to, and your memory is not uploaded to PAI.

**There are three ways in, all to the same node:**

| Way in | Good for | How to open it |
|---|---|---|
| Desktop app | Everyday use | Open the PAI app |
| Browser interface | When you do not want the app | Run `node dist/cli.js ui` in a terminal |
| Command line | Exports, imports, scripts | Run `node dist/cli.js <command>` in a terminal |

The desktop app and the browser interface show the same pages. This guide calls both "the interface".

**Two things to keep safe:**

- **The recovery key**: 32 characters, shown once when you create the node. It gets your memory back on a new computer. The node does not keep it, so you also type it for a few rare changes ([section 3](#3-create-the-node-and-the-recovery-key)).
- **Client keys**: one per assistant, starting with `paik_`, shown once when you add the assistant. It is how the assistant proves who it is.

---

## 2. Install

### Option 1: the desktop app (recommended)

The app is for Macs with Apple silicon. It is signed with a Developer ID and notarized by Apple, so macOS does not block it. The first time you open it, macOS asks once whether to open an app downloaded from the internet: choose "Open". Where to download it is not settled yet; until then the file is the disk image `PAI-0.1.0-mac-arm64.dmg` that the build writes to `desktop/build/out/`.

1. Open the disk image and drag PAI onto the Applications folder beside it. Then open PAI from Applications.
2. If you opened the app from somewhere else, it asks on first start whether to move to the Applications folder. **Choose "Move to Applications".** Assistants remember where the app is; if it moves later, they lose the node.
3. Closing the window leaves the app in the menu bar (the PAI mark: a ring with three nodes around a dot). To quit, click the menu bar item and choose "Quit PAI".

The menu bar item's menu has "Open at login". Turn it on so the daily backup is not missed.

### Option 2: from source

You need Node.js 24 or later.

```bash
npm install && npm run build
```

Then open the browser interface with `node dist/cli.js ui`, or use the command line.

To build the desktop app yourself:

```bash
cd desktop && npm install && npm run package
```

---

## 3. Create the node and the recovery key

The first time you open the interface you see "Your memory lives here".

1. (Optional) Open "Where the database key is kept" and choose where the key that encrypts the node's own data lives:
   - **macOS keychain**: the default on a Mac, recommended.
   - **A file only you can read**: the key sits in the node's folder.
   - **Under a passphrase**: you type it every time the node starts, and connecting assistants takes more work. See [section 13](#13-passphrase-mode).
2. Click "Create my node".
3. Your **recovery key** appears: 8 groups of 4 characters. **Write it down on paper now.**
   - It is shown only this once. The node does not keep it.
   - Do not take a screenshot, do not save it in a file on this computer, do not send it to anyone.
   - Anyone who has it can read your backups and take over your PAI identity. Without it nobody can restore a backup, including you.
4. Click "I wrote it down", type the two groups the page asks for from your paper, and click "Finish". If you get one wrong, "Show the key again" takes you back.

While the key is on screen, closing the window or reloading the page asks first, because the key cannot be shown again.

**When you will need the key again.** This computer does not keep it. You type it:

- to restore a backup ([section 11](#11-a-new-or-lost-computer-restore));
- to change the relay that devices use ([section 17](#17-devices-ai-hardware-and-maker-clouds-for-testing));
- to replace the node's own keys (`node dist/cli.js node rotate-keys`), for example if you think someone copied the node's folder.

Nothing else asks for it. If a web page, an assistant or a person asks for your recovery key, do not give it.

From the command line:

```bash
node dist/cli.js init
```

The node's data is in `~/.pai-node` by default. To put it elsewhere, pass `--home PATH` on the command line or set `PAI_NODE_HOME`.

---

## 4. Set up backups

Without backups, losing the computer means losing your memory. After you create the node, the Overview page reminds you of this step.

1. Open the Backups page.
2. Type a path under "Backup folder" and click "Save". Ideally another disk, or a folder that syncs by itself (iCloud Drive, Dropbox). Backup files are encrypted, so a synced folder is safe. For example `~/Documents/pai-backups`.
3. A first backup is written at once and listed under "Backups on disk". A folder that cannot be written to is refused on the spot and not saved.

From then on:

- **One backup a day, by itself.** Whenever the desktop app is open or an assistant is using the node, it checks and writes one if needed.
- **One more within ten minutes of a change that must not be lost:** you forgot a memory, changed or revoked a grant, added or removed an assistant or a device. This is what lets a restore know what you forgot or removed.
- **Thirty days are kept.** Older backups are deleted, always keeping the newest. So anything you forget is gone from every backup within 30 days.
- **Only the recovery key opens them.** A backup holds every memory with its history, your assistants and grants and the activity log, and, if you paired devices, what is needed to stay paired with them. It holds no private keys of any kind.
- **Backups written by earlier versions of the node cannot be restored any more.** After you update, check that the Backups page lists a new backup.

**One node at a time.** If you restore your memory on another computer and that computer uses the same backup folder, this node notices the other one's backup and stops. Every page then says "Your PAI has moved to another computer". See [section 14](#14-when-something-goes-wrong).

At the bottom of the Backups page you can **check your recovery key**: type what you wrote down to make sure it is right. Do it once after creating the node. Capitals, hyphens and spaces do not matter; the letter O is read as zero, and the letters I and L as one.

Command line:

```bash
node dist/cli.js backup set-folder ~/Documents/pai-backups
```

```bash
node dist/cli.js backup now
```

```bash
node dist/cli.js recovery verify
```

---

## 5. Add an assistant and connect an AI client

An "assistant" is one AI client on this computer, such as a desktop chat app or a coding tool. It has to support MCP and be able to start a local program. Add each client once; each gets its own key and its own permissions.

> Note: the node has been tried with two real clients: Codex (CLI 0.162) and Claude Code (2.1), on 2026-11-28. Both read, saved and forgot memories through it. For other clients the steps below follow their usual way of adding an MCP server; menu names may differ.

### 5.1 Add the assistant in the node

1. Open the Assistants page and click "Add an assistant".
2. Give it a name, such as "Desktop assistant".
3. Choose what it may do:
   - **General**: profile, preferences, schedule, goals, interests; read and propose.
   - **Work**: the same, plus work.
   - **Nothing yet**: you add grants yourself afterwards.
4. Check the list of permissions underneath and click "Add this assistant".

The page states one thing you should take seriously: whatever an assistant reads from your memory enters that AI provider's context and is governed by that provider. Decide who sees what before you grant it.

### 5.2 Copy the configuration

A window then shows two things, **only this once**:

- **The configuration for the AI client**, a piece of JSON like this:

  ```json
  {
    "mcpServers": {
      "pai": {
        "command": "/Applications/PAI.app/Contents/MacOS/PAI",
        "args": ["/Applications/PAI.app/Contents/Resources/app/node/dist/cli.js", "serve"],
        "env": {
          "ELECTRON_RUN_AS_NODE": "1",
          "PAI_CLIENT_KEY": "paik_…",
          "PAI_NODE_HOME": "/Users/you/.pai-node"
        }
      }
    }
  }
  ```

- **The client key**, which is the value of `PAI_CLIENT_KEY` in that configuration.

Click "Copy", paste the configuration into the client, and only then click "I saved it". Once the window is closed the key cannot be shown again; if you lost it, "New key" issues another.

### 5.3 Paste it into the client

In every client the idea is the same: add the `pai` entry to the client's MCP server settings, then **quit the client completely and open it again**. The client starts the node by itself; you run nothing.

- **Claude desktop app**: Settings → Developer → Edit Config opens `claude_desktop_config.json` (on a Mac, in `~/Library/Application Support/Claude/`). If the file already has `mcpServers`, add the `"pai": { … }` entry to it; otherwise paste the whole thing.
- **Claude Code**: pass the object that belongs to `pai` (from `{ "command"` to its closing `}`):

  ```bash
  claude mcp add-json pai '{"command":"…","args":["…","serve"],"env":{…}}' --scope user
  ```

- **Codex**: Codex reads `~/.codex/config.toml`, which is TOML rather than JSON. Add the same three things there, with the values from the window:

  ```toml
  [mcp_servers.pai]
  command = "/Applications/PAI.app/Contents/MacOS/PAI"
  args = ["/Applications/PAI.app/Contents/Resources/app/node/dist/cli.js", "serve"]

  [mcp_servers.pai.env]
  ELECTRON_RUN_AS_NODE = "1"
  PAI_CLIENT_KEY = "paik_…"
  PAI_NODE_HOME = "/Users/you/.pai-node"
  ```

  `codex mcp list` should then show `pai` as enabled.
- **Cursor**: add the `pai` entry to `mcpServers` in `~/.cursor/mcp.json`.
- **Other clients**: look for "MCP servers" or "tools". They need three things: the command, its arguments, and the environment variables.

**Do not put a configuration with a key into a file that is committed to a repository or shared with others.**

### 5.4 Check that it works

Say to the assistant:

> Call memory_categories and tell me which categories you may read and write.

It should list what you granted. Then look at the Activity page: there is a `memory_categories` entry from this assistant.

### 5.5 (Optional) Install the memory Skill

Without the Skill, an assistant uses memory only when you ask it to. The protocol repository has a Skill (`skill/pai-memory/SKILL.md`) that teaches an assistant to load your profile at the start of a conversation and to propose memories when it should. Clients that support Skills can install it; for Claude Code, put the `pai-memory` folder into `~/.claude/skills/`. Codex follows the instructions in `~/.codex/AGENTS.md`: put the body of `SKILL.md` (without the lines between the two `---` at the top) into that file.

---

## 6. Daily use

Once connected, talk to the assistant as usual.

**Have it remember.** Say: "Remember that I prefer short answers." The assistant proposes that memory to the node, and the node decides:

| The node's decision | When | Result |
|---|---|---|
| Saved at once | Inside the grant, and not more sensitive than the grant's "Save without asking up to" level (medium unless you changed it) | In effect immediately; other assistants with access can read it |
| Waits for you | More sensitive than that level, looks like health, finance or identity information, conflicts with another source, would change a memory you confirmed, was inferred from another source's memory that you have not confirmed, and so on | Goes to the Review page; not in your memory until you approve |
| Quarantined | Reads like an instruction to an AI, holds payment details or a password, looks like an attempt to manipulate an AI | Kept out of your memory; no assistant can see it |
| Refused | The assistant has no grant for that category | The assistant tells you which grant you could turn on |

**Have it look something up.** "What did I say about how I like answers?" The assistant searches the memories it may read. A memory it may not read does not exist as far as it can tell.

**Have it forget.** "Forget that I like tea." An assistant can forget what it wrote itself. For something another source wrote, it either has the "forget" action, or its request waits for you. The node answers "Forgotten. Removing it from 2 devices." when paired devices hold a copy: the memory is gone from the node at once, and each device is told to delete its copy ([section 17](#17-devices-ai-hardware-and-maker-clouds-for-testing)).

**Confirming inside the conversation.** If the client supports it, something that needs you appears as a yes/no question in that client, quoting the memory and naming where it came from.
- Yes: saved, and marked as confirmed by you.
- No: the proposal is deleted.
- Ignored or dismissed: it stays on the Review page. The question expires after 10 minutes.

The question is shown by the client application; the model cannot answer it for you.

**Shared between assistants.** A preference one assistant saved is there for another assistant that may read it, in its next conversation. That is the point of the node.

**Limits:** a memory holds up to 500 characters, and its optional structured value up to 4,096 bytes; each assistant may make 120 requests a minute.

---

## 7. The Review page

When something waits for you: an orange number appears next to "Review" in the interface; the desktop app shows the number next to its menu bar item and sends a notification (without content). The page refreshes by itself.

It has three parts.

### Waiting for your yes

Things an assistant or a device wants to remember that need your consent. Each says why it waits. Two of the reasons:

- "it is more sensitive than what you let this source save without asking": the grant's "Save without asking up to" level is lower than this memory's sensitivity ([section 9](#9-manage-assistants-and-grants)).
- "it was inferred from a memory of another source that you have not confirmed, or from one this source cannot read": one source concluded something from what another source wrote. Such a memory always waits for you, so that one source cannot get a fact into a category it may not write by way of another.

- **Approve**: saved, and marked as confirmed by you.
- **Approve under a category**: when the node thinks the content belongs in a more sensitive category (a diagnosis filed under food preferences, say), it suggests that category. This is usually the right choice. After that, only assistants granted that category can read it.
- **Reject**: deleted, with nothing left behind.

"Approving replaces: …" means it would take the place of an existing memory, which then moves into the history.

### Quarantined

Content that looks risky. Usual reasons: it reads like an instruction to an AI, it holds payment details, a password or a key, or it looks like an attempt to manipulate an AI.

- **Discard**: delete it. Right in most cases.
- **Keep it anyway**: add it to your memory. Only when you are sure it was a false alarm, because assistants that may read it will see it and may act on it.

The risk rules are heuristics and will sometimes be wrong. A false alarm costs you one click; nothing is lost.

### Requests to forget

An assistant asks to forget something another source wrote, in its own words.

- **Forget it**: the memory and its whole history are erased.
- **Keep it**: nothing changes.

**If you do nothing:** waiting and quarantined items are deleted after 30 days.

Command line:

```bash
node dist/cli.js queue list
```

```bash
node dist/cli.js queue approve <memory id> --category health.medical
```

The rest is in the [command reference](#16-command-reference).

---

## 8. Manage memories

Open the Memories page.

- **Find**: the search box filters by content, category and source; the menu next to it filters by top-level category.
- **Details**: click a memory to see its category, sensitivity, source, times, structured value and history.
- **Mark as confirmed**: tells the node this one is right. An assistant then cannot change it without asking.
- **Forget**: erases the memory and its whole history. **This cannot be undone.** The node keeps only a marker without content (the protocol uses it to tell paired devices to delete their copy). If devices hold a copy, the page says "Forgotten. Removing it from 2 device(s)."; the Devices page shows, for each device, how many deletions it has not confirmed yet. The same fact can be saved again later, as a new memory. The bottom of the page says how many have been forgotten.
- **Derived from something you forgot**: a memory can say that it was inferred from another one. Forgetting the first does not forget the second. When there are such memories, a card with this title lists them at the top of the page. Open one to forget it too.
- **Add a memory**: write one yourself.
  - "What to remember": one fact as a sentence, such as "The user prefers short answers."
  - "Category": from the table below, such as `preference.food`.
  - "Key" (optional): a name for a fact that has one value at a time, such as `reply_length`. A new value under the same category and key replaces the old one.
  - What you write passes the risk rules too; if it is held, you are asked whether to save it anyway.

### Categories

| Category | Holds | Default sensitivity |
|---|---|---|
| `profile` | How to address you, languages, time zone, basic background | low |
| `preference` | Communication style, work habits, tastes | low |
| `schedule` | Plans and routines | low |
| `goal` | Goals you are working toward | low |
| `interest` | Topics and hobbies | low |
| `work` | Role, projects, deadlines | medium |
| `device` | Device state and context of use | medium |
| `place` | Home, work, places you often visit | high |
| `relationship` | People in your life | high |
| `health` | Health, medical information, body metrics | restricted |
| `finance` | Income, accounts, spending | restricted |
| `identity` | Documents, government ids, biometrics | restricted |

Categories have subcategories, joined with a dot: `preference.food`, `health.sleep`.

---

## 9. Manage assistants and grants

Open the Assistants page. Each assistant has a card.

### A grant has four parts

| Part | Meaning |
|---|---|
| Category | What it covers. `schedule.today` is that one category; `preference.*` is `preference` and everything below it; `*` is every ordinary category |
| Actions | Read, propose (writes go through the node's checks), forget (may forget what other sources wrote) |
| Read up to sensitivity | Memories above this level cannot be read or forgotten, and the assistant cannot tell they exist. Default: medium |
| Save without asking up to | Proposals at or below this level are saved without asking; anything more sensitive waits on the Review page. Default: medium; "nothing" makes every proposal wait |

Worth knowing:

- **`*` never covers health, finance or identity.** Those must be named, for example `health.sleep`.
- **To read a restricted category**, set "Read up to sensitivity" to restricted.
- **Saving high or restricted content without asking** is allowed only for one exact subcategory, for example a sleep band writing `health.sleep`.
- A grant can have an expiry time, after which it stops working.
- An assistant can have several grants; they add up.
- **This level is about sensitivity only.** A proposal that looks like health, finance or identity information, one inferred from another source's unconfirmed memory, and everything from an assistant with "Review everything it proposes" still wait.
- **What an assistant wrote itself** it can look up by id and forget. In search it finds only what its read grants cover.
- **Changes apply at once**, on the assistant's next request. Nothing needs restarting.

"Add a grant" creates one; "Revoke" next to a grant removes it. While you fill in the form, the page writes out in one sentence what the assistant will be able to do, with any warnings.

### The two switches

- **Review everything it proposes**: every proposal from this assistant goes to the Review page. Good for an assistant you have just connected and do not trust yet.
- **Ask me inside its conversation**: on by default. Off: what needs you only waits in the interface.

### Keys and the rest

- **New key**: issues a new one; the old one stops working at once. Use it if a key may have leaked, and after restoring a backup. Remember to paste the new configuration into the client.
- **Revoke key**: cuts the assistant off at once, keeping its grants and what it wrote.
- **Rename**: changes the display name only.
- **Remove**: deletes the assistant, its key and its grants. Memories it proposed stay.

---

## 10. Activity

The Activity page lists who did what and when: every read, search, proposal and forget by an assistant, and everything you did, each with its outcome. It can be filtered by assistant.

The log **never holds memory content**, only memory ids. To see what an assistant read or was refused, look here.

```bash
node dist/cli.js audit --agent "Desktop assistant" --limit 100
```

---

## 11. A new or lost computer: restore

You need two things: **the folder with your backups** and **the recovery key**.

1. Install on the new computer ([section 2](#2-install)) and open the interface.
2. On "Your memory lives here", click "Restore from a backup".
3. Type the folder that holds your backups and click "Look for backups". Give the whole folder, not one file, so that the node can see every backup. The page says how many it found. Files in an older backup format are counted separately and ignored.
4. Type the recovery key and click "Show what would be restored". A wrong key is reported at once.
5. Read "What this restore will do". Nothing has been restored yet.
   - **Which backup.** The newest is selected. You can pick an older one, or tick "Leave this backup out altogether" for one you do not trust.
   - **Carried over from newer backups.** If you pick an older backup, whatever you forgot, revoked or removed after it was written is still forgotten, revoked or removed. A restore never brings those back.
   - **A newer backup that cannot be read**, for example because it is still syncing. What it records cannot be carried over, so something you forgot could come back. Wait for it, leave it out, or tick "Restore anyway, without them".
   - **Devices that will be reconnected.** Untick any that should not come back: it is told to unpair and delete what it holds.
   - **Paired after this backup: pair these again.** Devices the chosen backup does not know.
   - **Check these devices.** A device whose keys differ from one backup to another. Make sure it is yours.
   - Changes you made after the newest backup was written are in no backup. If you forgot something in that time, forget it again afterwards.
6. Click "Restore". If the backups in the folder changed while you were reading, nothing is restored and the page asks you to look at the plan again.
7. Three things remain:
   - **Give each assistant a new key.** Assistants and grants come back, but a backup holds no keys. On the Assistants page click "New key" for each and paste the new configuration into that client.
   - **Pick a backup folder.** That setting belongs to each computer. If the old computer may still be running, pick the folder it used: the old node stops by itself when it sees this computer's first backup there.
   - **Pair again** any device listed under "Paired after this backup".

Your recovery key stays the same. Paired devices follow the new computer by themselves ([section 17](#17-devices-ai-hardware-and-maker-clouds-for-testing)).

A backup can only be restored where there is no node yet. It never overwrites one.

### If the old computer was stolen

Tick "The old computer was stolen" in step 5. Whoever has the computer may have written backups into your folder, so:

- the newest backup written under an earlier certificate of the node is offered first, if there is one. A node gets a new certificate when it is restored, when its relay changes and when its keys are replaced. A node that never did any of these has had one certificate only, and its folder holds no such backup. The page then says so, and asks you to check the devices yourself;
- what only the stolen computer's backups would remove is listed, and you can tick "Leave this out" for each.

After the restore, your devices follow the new computer and no longer listen to the stolen one. The assistants' keys on the stolen computer do not work on the new node. The recovery key is not stored on the stolen computer.

### Command line

```bash
node dist/cli.js restore /path/to/backup-folder --home ~/.pai-node
```

The command asks for the recovery key, prints the plan, and asks before it restores. In a terminal it also asks about each device. The choices of step 5 are options:

| Choice | Option |
|---|---|
| Restore another backup than the newest | `--backup FILE` |
| Leave a backup out altogether | `--exclude FILE` |
| The old computer was stolen | `--stolen` |
| Leave out a removal that only the stolen node's backups record | `--keep ID` |
| Do not reconnect a device | `--remove-device ID` |
| Restore although a newer backup cannot be read | `--accept-unreadable` |
| Set the backup folder of the new node at once | `--backup-dir DIR` |

---

## 12. Export, import and taking memory to another assistant

These three are in the command line only, for now. If you have only the desktop app and no source checkout, the command line is reachable like this (one line):

```bash
ELECTRON_RUN_AS_NODE=1 /Applications/PAI.app/Contents/MacOS/PAI /Applications/PAI.app/Contents/Resources/app/node/dist/cli.js --help
```

**Export everything:**

```bash
node dist/cli.js export --out ~/Desktop/pai-export
```

You get a JSON file and a readable Markdown copy. **An export is not encrypted by default**; the command warns you and asks first. `--history` adds superseded versions.

To encrypt it, put a passphrase in an environment variable and name the variable:

```bash
PAI_EXPORT_PASS='your passphrase' node dist/cli.js export --out ~/Desktop/pai-export --passphrase-env PAI_EXPORT_PASS
```

**Import:**

```bash
node dist/cli.js import ~/Desktop/pai-export/pai-export-….json
```

By default every item goes to the Review page for you to approve. `--trusted` says you trust the file, and ordinary items are saved at once. A sealed export takes its passphrase through `--passphrase-env` too.

**For an assistant without PAI (the manual bridge):**

```bash
node dist/cli.js bridge export --categories "preference.*,profile.*"
```

This prints text you can paste into any assistant as background. Note that a pasted copy is outside PAI's control: grants, revocation and forgetting do not reach it.

---

## 13. Passphrase mode

If you chose "Under a passphrase" when creating the node, the database key is encrypted with your passphrase. The cost:

- You unlock the interface with the passphrase every time you open it.
- **Each assistant's client configuration must supply the passphrase too**, or the assistant gets only "node locked". Add `PAI_NODE_PASSPHRASE_FILE` to the configuration's `env`, pointing at a file that holds only the passphrase and that only you can read; or `PAI_NODE_PASSPHRASE` with the passphrase itself.
- If you forget the passphrase, the only way back is the recovery key and a backup.

The keychain or the file is enough for most people. Passphrase mode suits cases such as a computer account shared by several people.

---

## 14. When something goes wrong

**The page says "Open this page from your terminal".**
The browser interface answers only the address that this run of `pai-node ui` printed. If the command was restarted, or you typed the address without its key, you get this. Run the command again and use the address it opens or prints. The desktop app does not have this problem.

**The assistant cannot find the memory tools, or the client says the MCP server failed to start.**
- Make sure you quit the client completely and reopened it after pasting the configuration.
- Make sure the files named by `command` and `args` still exist. If the desktop app was moved, the paths are stale: click "New key" on the Assistants page and paste the new configuration.
- Run the configuration's command by hand in a terminal, with the variables from `env`. When it works it prints a line with `serving MCP over stdio` and waits for input.

**The assistant says it has no permission (permission_denied).**
It asked for a category it has no grant for, or its key no longer works. Check its grants on the Assistants page; the refused request is on the Activity page. With a key that no longer works, an assistant can still list categories, but reads and writes are refused.

**The assistant says the node is locked (node_locked).**
The node is in passphrase mode and this assistant's configuration has no passphrase: see [section 13](#13-passphrase-mode). The same happens when the Mac keychain is locked; unlock it.

**Ordinary content was quarantined, or I am always asked to confirm.**
The risk rules err on the side of holding things. On the Review page click "Keep it anyway" or "Approve". If an assistant you trust keeps waiting for you in one category, give it a grant for that exact subcategory with a higher "Save without asking up to".

**I did not save a key, or it may have leaked.**
Click "New key" on the Assistants page. The old key stops working at once.

**I lost the recovery key.**
The node keeps working, but if the computer breaks, no backup can be restored. You also cannot change the relay or replace the node's keys. A node's recovery key cannot be replaced today. The safe way out: export everything, create a new node (which gives you a new recovery key), and import. An export holds memories only, not assistants, grants or devices, so add your assistants and pair your devices again in the new node.

**Someone may have seen my recovery key.**
With a backup file, they can read your memory. They can also take over your PAI identity, which is what your devices trust. The recovery key cannot be replaced today. Move the backup folder somewhere they cannot reach, then move to a new node as described above, and pair your devices with the new node.

**The page says "Your PAI has moved to another computer".**
The backup folder holds a backup from a newer node of yours, so this node has stopped: it serves no assistants and no devices, and writes no more backups. This is what should happen to the old computer after a restore. Use the PAI on the other computer. A stopped node does not start again. If you did not move your PAI, someone who has your recovery key did, or someone restored your backup elsewhere: restore your newest backup on a computer you trust ([section 11](#11-a-new-or-lost-computer-restore)).

**My computer was stolen.**
Restore on another computer and tick "The old computer was stolen" ([section 11](#11-a-new-or-lost-computer-restore)).

**A backup failed.**
Most likely the backup folder is missing or cannot be written to (an external disk that is not plugged in, for example). Save the folder again on the Backups page, or click "Back up now" to see the error. The node tries again by itself once a minute.

**A restore says my backups are in an old format.**
Backups written by earlier versions of the node cannot be read any more. If the node that wrote them still exists, update it, let it write a new backup, and restore that one.

**I want to start over.**
Quit the app and every AI client, and delete the node's folder (`~/.pai-node` by default). If you used the macOS keychain, also delete the entry named "PAI node database key" in Keychain Access. This deletes all your memory for good, unless you have a backup and the recovery key.

---

## 15. What it cannot do yet

- **AI hardware you can buy:** connecting devices is built and can be tried with simulated devices (section 17). There is no public relay yet, so real products cannot connect for now.
- **Changing the relay while devices are paired:** refused. Remove the devices, change the relay, and pair them again.
- **Assistants on a second computer:** they cannot connect to the node on this one yet.
- **AI on the web or on a phone**: it cannot reach the node on your computer until the node supports remote connections.
- **A full release**: the desktop app is signed and notarized for Macs with Apple silicon, but there is no place to download it from yet, no automatic update, and no build for Intel Macs, Windows or Linux.
- **Export and import in the interface**: command line only. The same goes for replacing the node's own keys.
- **Replacing the recovery key**: not possible; the protocol does not define it yet either.
- **Importing another assistant's memory export**: not built.
- **Search by meaning**: search matches words, not paraphrases.

---

## 16. Command reference

Every command starts with `node dist/cli.js` (left out below). The full list: `node dist/cli.js --help`.

| Task | Command |
|---|---|
| Open the browser interface | `ui [--port N] [--no-open]` |
| Create the node | `init [--key-store keychain\|file\|passphrase] [--backup-dir DIR] [--relay URL]` |
| Show the node's status | `status` |
| Add an assistant | `agent add --name NAME --preset general\|work` |
| List assistants | `agent list` |
| New key / revoke key / remove | `agent rotate-key NAME`, `agent revoke-key NAME`, `agent remove NAME` |
| Review everything it proposes | `agent always-ask NAME on\|off` |
| Confirming in the conversation | `agent confirm-in-chat NAME on\|off` |
| Add a grant | `grant add NAME --category FILTER --actions read,propose[,forget] [--max-sensitivity LEVEL] [--auto-accept none\|LEVEL] [--expires TIME]` |
| List / revoke grants | `grant list [NAME]`, `grant revoke GRANT-ID` |
| See what waits | `queue list` |
| Approve / reject a proposal | `queue approve ID [--category CATEGORY]`, `queue reject ID` |
| Quarantine: keep / discard | `queue release ID`, `queue discard ID` |
| Forget requests: yes / no | `queue forget-approve REQUEST-ID`, `queue forget-reject REQUEST-ID` |
| List memories | `memory list [--category FILTER]` |
| Show one / its history | `memory show ID`, `memory history ID` |
| Add a memory | `memory add --category CATEGORY --content "TEXT" [--key KEY]` |
| Confirm / forget | `memory confirm ID`, `memory forget ID` |
| Memories derived from one you forgot | `memory derived` |
| Backups | `backup set-folder DIR`, `backup now`, `backup list` |
| Check the recovery key | `recovery verify` |
| Restore | `restore BACKUP-FOLDER --home NEW-HOME` (options in [section 11](#11-a-new-or-lost-computer-restore)) |
| Replace the node's own keys | `node rotate-keys` |
| Export / import | `export --out DIR`, `import FILE [--trusted]` |
| Text for another assistant | `bridge export --categories "FILTER,FILTER"` |
| Activity | `audit [--agent NAME] [--limit N]` |

Levels are `low`, `medium`, `high` and `restricted`.

## 17. Devices: AI hardware and maker clouds (for testing)

Besides the assistants on this computer, AI hardware can connect too: a ring, earbuds, glasses, a desk device, or the maker's cloud service behind them.

**Where it stands:** this part is built and runs end to end on one computer with simulated devices. PAI does not operate a public relay yet, so for now it is for internal testing, not for pairing products you can buy.

### How a device connects

Devices do not use your home network. They go through a **relay**:

- The node and each device have an inbox on the relay. Both sides only fetch and deliver.
- Nothing has to be opened on this computer.
- The relay sees sealed messages of fixed lengths. It sees no content and has no accounts.

Devices sync while the PAI app (or `pai-node run`) is running. An assistant that is using the node also passes messages on, so a memory you forget in a conversation reaches your devices without the app. When nothing is running, a device uses its own cached copy, for at most 7 days, and its proposals wait on the relay.

### The relay

Every node has a relay from the moment it is created. A node created without one names PAI's default relay, which does not exist yet. So for testing, name your relay when you create the node:

```bash
node dist/cli.js init --relay https://relay.example
```

The Devices page shows "Through …" with the relay's address. "Change relay" next to it asks for the new address and your recovery key. A relay can be changed only while no device is paired.

### Adding a device

1. Open **Devices**.
2. Choose **Add a device**. The page shows a QR code that is valid for 10 minutes and works once.
3. Scan it with the device or the app that came with it. For a device that cannot scan, choose **Show a code** and use the 12-character code.
4. When the device has sent its request, the approval dialog opens by itself.

### What to look at before approving

| Shown | Meaning |
|---|---|
| Name, maker, model | What the device says about itself, in quotation marks. You can change the name |
| A notice | Where what the device reads will go (below) |
| The access it asks for | One line per category, with "asks up to" and a level: the most sensitive memories it wants to read there. Untick any line, or lower its level |

The two notices:

- **A device:** what it reads may be sent to its maker's AI service to answer you.
- **A maker cloud:** this is the maker's cloud service; it keeps a copy of what it may read, and must delete it when you forget a memory or remove the connection.

At pairing a device can get at most what it asked for: no other category, no other action, and no higher level than "asks up to". Restricted categories (health, finance, identity) start unticked. What it may save without asking follows the usual rule (up to medium). To give more later, add a grant on the Devices page.

### After pairing

- It receives what it may read within a few seconds, and changes after that.
- What it proposes is checked like an assistant's proposals: ordinary ones are saved, sensitive ones wait in Review.
- To assistants and other devices, its memories come from its category name (for example "AI wearable"), never the brand or model. Only you see the real name.
- A device does not have to tell you each time it saves something. You see every save in the node. If you ask the device what it remembers, it must answer truthfully.
- A device uses its copy for at most 7 days without hearing from the node. While the node runs it sends each device a sign of life every 24 hours, so this limit is reached only when the node is off for a week or its messages do not arrive. The device then stops using its copy until it hears from the node again.

### Forgetting and revoking

- When you forget a memory, the node tells every device that holds it and waits for each to confirm. "Deletions not yet confirmed" on a device's card is what is still outstanding.
- Revoking a grant tells the device to delete what it cached in that category.
- Removing a device ends its access at once and tells it to delete everything it cached. Memories it wrote stay.

**Removed devices** are listed on the Devices page, each with one of three states:

| State | Meaning |
|---|---|
| it has not confirmed yet that it deleted everything | The node is waiting for the device's answer |
| confirmed that it deleted everything | The device answered |
| it did not confirm within 30 days | The node stopped waiting. A device that follows the protocol stops using its copy 7 days after it last heard from the node |

One limit to know: the node tells and records confirmations. Whether a device or a maker's cloud really deletes depends on it following the protocol.

### A new computer

After a restore (section 11), paired devices **do not have to be paired again**. The new node sends each one its new certificate; devices trust your identity, not a machine. Before the restore you see the list of devices and can leave any out. Only a device paired after the backup was written has to be paired again.

### Command line

| To | Command |
|---|---|
| Show the relay | `relay show` |
| Change the relay (asks for the recovery key) | `relay set https://…` |
| Make a pairing code and wait | `device invite` (QR text), `device invite --code` (12 characters) |
| See waiting requests, each with "up to LEVEL" | `device requests` |
| Approve or decline | `device approve <invite-id> [--grant SPEC]`, `device decline <invite-id>` |
| List devices, with a "Removed:" part | `device list` |
| Remove a device | `device remove <device-id>` |
| Keep devices in sync without the interface | `run` |

With `--grant`, `device approve` can only narrow what the device asked for.

### Try it on this computer

```bash
npm run build
```

```bash
npm run demo:devices
```

The second command starts a relay, a throwaway node, an AI app, a simulated ring and a simulated maker cloud on this computer, and runs through pairing, sharing, forgetting and removal. It does not touch your real node or the network.
