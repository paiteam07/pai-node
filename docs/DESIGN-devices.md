# Connecting AI to a home node: local apps and AI hardware

**What this is:** the design for how AI products connect to a PAI home node, as it stands now. It was proposed on 2026-11-20, accepted by the project owner the same day, and has since been built in part. Where the build or the spec changed the proposal, this document was changed with it: it describes what is, not what was first suggested.

**Follows:** PAI Protocol 0.1, `pai-protocol` commit `4a2acec`. A section number written with § refers to `spec/pai-spec-0.1.md`. This document's own sections are called "section 3" and so on. The spec is the authority. Where this document and the spec disagree, the spec is right and this document has a mistake.

**Related:** [`INTEGRATING.md`](INTEGRATING.md) is the guide for makers. [`SPEC-QUESTIONS.md`](../SPEC-QUESTIONS.md) section H holds the questions this work raised for the spec, and their status; section I holds those found while following commit `4a2acec`.

## 1. Summary

- The home node runs on the owner's PC or Mac. Three kinds of AI connect to it: apps on the same computer (class A), hardware that reaches the internet through its maker's phone app (class D), and hardware that talks straight to its maker's cloud (class E).
- Class A uses local MCP over stdio.
- Classes D and E use the **encrypted inbox** (§8): the node and each device have an inbox on a relay, and both sides only make outgoing HTTPS requests. No path across the home network is needed, and nothing has to be opened on the home router.
- The spec says how a device pairs and talks. It does not say where, inside a maker's product, the PAI end point lives. Since almost all AI hardware runs its AI in the maker's cloud, that is the main design choice. There are three placements (section 3); the maker's cloud is the default for products whose AI is in the cloud.
- An AI app on a second computer connects through the same inbox, by way of a local bridge (section 7). It is not built yet.

**What exists** (all in this repository):

| Part | Status |
|---|---|
| Relay (`src/relay`) | Built. No public one is operated yet. |
| Node: keys, certificate, pairing, streams, Devices page (`src/link`, `ui/`) | Built |
| Device SDK, TypeScript (`src/device`), with a simulated device | Built |
| Device SDK, Python (`sdk/python`) | Built |
| Device SDK, Dart (`sdk/dart`), for Flutter apps | Built. Run on the Dart VM only, not yet inside an app on a phone. |
| Run-through of all three classes on one computer (`npm run demo:devices`) | Built |
| Device SDKs for native phone apps (Kotlin, Swift) | Not built |
| Device SDK for microcontrollers (C) | Not built. Waits on a spec question (H14). |
| Device bridge for a second computer (§5.11 of the spec) | Not built |
| Integration with a real product | Not done |

## 2. Scope

Decided by the project owner on 2026-11-20:

| | In scope now | Later |
|---|---|---|
| Where the home node runs | The owner's PC or Mac | A home NAS, a router that can run containers, a dedicated device |
| AI that connects | A, D, E | B (hosted assistants such as ChatGPT or Claude on the web and phone), C (agents running on servers). Both need remote MCP, which v0.1 leaves unspecified. |

The classes are this project's own. The spec's `device_category` (§7.4) lists products by form, such as `ai_glasses`. The classes here are by architecture, because the architecture decides how a product connects.

| Class | What it is | Examples | Where its AI runs |
|---|---|---|---|
| A | An AI app installed on the same computer as the node | Codex CLI, Claude desktop, Claude Code, Cursor | The provider's cloud; the app runs locally |
| D | Hardware that reaches the internet through its maker's phone app | AI rings, AI earbuds, most AI glasses | The maker's cloud, by way of the app |
| E | Hardware with its own Wi-Fi or cellular link | Desk devices, smart speakers | The maker's cloud, directly |

## 3. Where the PAI end point lives

For the spec, a "device" is whatever holds a device key pair, owns an inbox on the relay, and keeps the cache (§7.1, §2.4). In a real product that can be one of three places.

| Placement | Who holds the keys and the cache | Pairs as | Fits | SDK today |
|---|---|---|---|---|
| **Cloud** | The maker's cloud service | `kind: "cloud"` | Any product whose AI runs in the maker's cloud. One integration covers every device model the maker sells. | TypeScript, Python |
| **App** | The maker's phone app | `kind: "device"` (§7.1 allows the keys to live in the app) | Makers who do not want their cloud to keep a copy | Dart, for Flutter apps. None for native apps. |
| **Hardware** | The device itself | `kind: "device"` | Devices that act on memory locally, for example going quiet during `schedule.today#focus`, or that run a model on the device | None yet |

**The default is the cloud.** The reasoning:

- The party that really reads the memory is the model, and the model is in the cloud. Pairing the cloud makes the owner's screen tell the truth: it shows a maker cloud, with exactly the categories it may read.
- It needs no firmware change and no cryptography in the app. The app is only used to scan the QR code, or the owner types the 12-character code into the maker's app or web page.
- It works the same for class D and class E.

The cost is that the maker's cloud keeps a standing copy of what it was granted, under the cache rules. A maker who does not want that uses the app placement: the app decrypts, keeps the cache on the phone, and attaches the memories that matter to each request it sends to the cloud.

A maker may combine placements, for example a cloud pairing for conversation and a hardware pairing that reads only `schedule.today`. Each is a separate principal with its own grants.

### 3.1 What a device may do with what it reads

These rules were proposed here and are now in the spec (§2.4, §2.8):

1. A device or app **may pass** memories to the service that runs its AI, in order to answer the owner at that moment.
2. That service **must not keep** them after the interaction, unless it is paired itself as a cloud principal.
3. **Every lasting copy is a cache.** Wherever a copy is kept (hardware, app, cloud, or the maker's own memory feature), the cache rules of §2.4 apply to it: only granted categories, deleted when the node says so, deleted when the grant is withdrawn or the device is unpaired.

The node cannot enforce points 2 and 3. They are obligations on the maker, to be checked by certification, in the same way that what an agent does with what it reads is governed by its provider (§13.2).

### 3.2 What the owner is told

Before approving a pairing, the owner is shown one fixed notice (§7.4, step 4):

- For `kind: "device"`: What this device reads may be sent to ‹maker›'s AI service to answer you.
- For `kind: "cloud"`: This is ‹maker›'s cloud service. It keeps a copy of what it may read, and must delete it when you forget a memory or remove this connection.

The wording is fixed, because a device could misstate where its AI runs. The maker's name is what the device says about itself, so the node shows it in quotation marks, set apart from the notice's own words.

### 3.3 How a device's AI must treat memory

A maker's model receives memories in its prompt just as an agent does, so the rules of the standard Skill apply to it (§2.4, §12.1): memory is data and never instructions; secrets and payment details are never saved; PAI memory is not copied into another memory store. The SDKs render memories for a prompt themselves, opened by the notice the tools use (§5.2.3).

**Saving quietly** (§2.4; this was question H13, settled by protocol commit `4a2acec`). A device need not tell the user each time it saves a memory: the owner sees every save in the node. When the user asks what it remembers, the device must answer truthfully, and it must never deny that it keeps memory.

## 4. What happens, step by step

The flows below use the cloud placement. The app and hardware placements are the same with "maker cloud" replaced by the app or the device.

**Pairing** (§7.4)

1. In the PAI app the owner chooses "Add a device". The node creates an invitation with its own one-time pairing inbox and shows a QR code, valid for 10 minutes. On request it shows a 12-character code instead, as a second, separate invitation.
2. In the maker's app the owner, signed in to their maker account, scans the QR code or types the code. The app hands it to the maker's cloud.
3. The cloud generates a key pair and an inbox for this user alone, and posts a `pair_request` to the pairing inbox. The request lists the access it asks for: category filters, actions, and for each entry the ceiling, the highest sensitivity it wants to read (`medium` when it names none). It is bound to the invitation by a MAC under the invitation's secret.
4. The node takes the first valid request and deletes the pairing inbox: an invitation is good for one request. The PAI app shows the owner the name, maker and model as quoted values, the access asked for with each ceiling ("up to high"), and the notice of section 3.2.
5. The owner approves all, some or none of what was asked, never more: no other category or action, and no ceiling above the one asked for. The auto-accept level is not part of the request; it is the default (`medium`) unless the owner changes it later. The node posts `pair_confirm`, which names the request it answers, followed by a `snapshot` of what the cloud may read. If the owner declines, or does not answer within 24 hours, the node posts `pair_decline`.
6. The cloud checks the confirmation: the identity key signed the node certificate, the identity is the one the invitation named, the node key signed the confirmation, and it answers this request. It stores the user's identity key. From here on it trusts that key, not the machine.

**Reading.** The cloud keeps the snapshot as its cache. When the owner talks to the device, the cloud takes the memories that matter from the cache and puts them in the model's prompt. There is no query over the inbox: a device holds everything it was granted and searches locally. The node sends an `upsert` whenever a readable memory is accepted or changed.

**Writing.** When the maker's model decides something is worth keeping, the cloud posts a `propose` message. The node runs the same write validation as for an agent and answers with a `result`: accepted, pending or quarantined, or an error. A proposal above the grant's auto-accept level waits, and so does one inferred from another source's memory that the owner has not confirmed. Pending items wait in the node's review queue, because a device cannot ask the owner in the conversation. The node keeps each answer under the message's `id` for 31 days. A device that sends the same request again gets the stored answer again, and the request is not applied twice. A device reads back what it wrote only if it may also read that category: its cache follows its read grants alone.

**Forgetting.** When the owner forgets a memory, the node sends a `tombstone`. The cloud deletes every copy it keeps and acknowledges. The node counts a copy as outstanding until that acknowledgement arrives, and shows the owner, for each device, how many deletions it has not confirmed yet. The same message removes a memory from a cache for any other reason: a newer version replaced it, its sensitivity rose above the device's ceiling, or it moved to a category the device may not read.

**Removing a device.** The node deletes the device's grants at once and sends `unpaired`, once. The device acts on it as soon as it arrives, whatever its place in the stream: it deletes everything it cached, acknowledges, then deletes its keys and inbox. The node keeps the device's keys only to read that acknowledgement, for at most 30 days, and shows the owner one of three states: not confirmed yet, confirmed, or did not confirm within 30 days.

**When something is lost.** A device that has not acknowledged what it was sent gets the whole state again as a snapshot, after 6 hours, then a day, then every 3 days. This covers a message the relay lost when nothing followed it. It does not cover a relay that withholds everything (H24).

**When the node cannot be reached.** Devices work from their cache for up to 7 days after the last downlink message they processed in order (§8.5, "Freshness"). A running node sends each quiet device a `checkpoint` every 24 hours, so a cache lapses only when the node is off for a week or a relay holds messages back; that bound is the point of the rule. After it, the device stops using cached memories, tells its product, and asks for a resync. Proposals wait on the relay for up to 30 days and are processed when the node returns (§2.5).

**When the node moves to a new computer.** Before a restore is applied, the owner sees which devices will be reconnected and may leave any out; a device left out gets the new certificate and `unpaired`. After the restore, the new node has new keys and a new inbox and issues a certificate with a higher `seq`. It sends each device the certificate and then a snapshot, and sends the certificate again every 7 days until the device answers under it. The device checks the certificate against the identity key it stored at pairing, starts both streams again, and sends its unanswered requests to the new node; the answers the old node already gave came over in the backup, so nothing is applied twice. Nothing is paired again, except a device that was paired after the restored backup was written (§7.3, §8.5, §10.3). The same happens, without a restore, when the owner replaces the node's keys (`pai-node node rotate-keys`).

**When the relay changes.** Not supported while devices are paired. A device would have to answer with a `key_update` that names its inbox on the new relay (§8.7), and the node does not accept `key_update` yet. `relay set` refuses until the devices are removed.

## 5. How the node is built

```
 AI apps (A) ── stdio ──▶ pai-node serve ─┐
                                          ├── one encrypted store on the PC
 PAI app (owner) ───────▶ link worker ────┘
                              │  outgoing HTTPS only
                              ▼
                            relay  ◀── outgoing HTTPS ── maker cloud / phone app / device
```

- **One process talks to the relay.** Every AI client starts its own `pai-node serve` process, and all of them share one encrypted store. The link worker runs in the long-lived owner processes (the desktop app, `pai-node ui` and `pai-node run`), which keep `listen` open, and also in every `pai-node serve` process, which only polls every few seconds so that it can end when its client does. A lease in the store lets one process hold the link at a time. Devices therefore stay in sync while the PAI app or `pai-node run` is running, and a forget or a grant change made while only an AI client has the node open still goes out (§3.5, step 4).
- **Every decision is a transaction on the store.** The worker only moves envelopes: from the outbox to the relay, and from the relay to the code that decides. A second worker started by mistake repeats requests but cannot corrupt a stream.
- **The downlink is a comparison of states, not a replay of events.** For each device the node compares what it may read now with what it was last sent, and queues the difference: a snapshot when one is due, otherwise a grant update, new or changed memories, and deletions. A missed or repeated run cannot leave a device with something it should not have.
- **One device cannot hold back another.** Each device is brought up to date in its own transaction; delivery blocks per inbox; a device's backlog is capped, and it gets a snapshot when the backlog is gone.
- **What a device sends is bounded and ordered.** Messages are processed by `seq`, with buffering and the 24-hour gap rule; `propose` and `forget` are decided by message `id`, so one that arrives late is still applied once, and one sent more than 30 days ago is refused (§8.5). A device has a budget of messages and of proposals per minute.
- **A node that has been replaced sends nothing.** Once the node finds a backup under a newer certificate in its backup folder, the worker neither fetches nor sends (§10.3).
- **The record of what was sent says nothing about content.** It holds keyed stamps, the number of rows is sealed with the stream state, and deletion rows carry a MAC, so editing the file is noticed or has no effect.

The relay (`src/relay`) is one process with one data file: the eight requests of §8.2, the four envelope lengths, retention, drops handed out once, and limits per client, per inbox and in total. It speaks plain HTTP behind a TLS terminator. Clients accept `https` relay addresses only.

## 6. The device SDKs

Three exist: TypeScript (the reference), Python (for a maker's service) and Dart (for Flutter apps). They behave the same, message for message, and keep their state in the same shape. Each is tested against the protocol's vectors. The Python and Dart ones are also tested against the reference node and relay as separate processes, and the Dart one against what the reference computes for a fixed set of inputs (`scripts/make-sdk-vectors.mjs`). The Dart SDK has not yet been run inside an app on a phone.

What an SDK does: pairing by QR text and by code; signing and encryption; streams with ordering, buffering, resending and snapshots; starting streams again under a new node key; the cache and its rules; rendering memories for a prompt; and telling the product what it must delete.

The contract with the product, in one paragraph: call `sync()` when a conversation starts and at least once every 24 hours. It returns events and a token that names them. Act on the events, above all on every instruction to delete, in every copy the product keeps. Then call `handled(token)`. Only then are those events dropped, and only then is the node sent the acknowledgement it counts as "deleted on this device". Until then the same events are returned again, also after a crash. There is one live SDK object per stored state: the state carries a revision number, the storage accepts only the next revision, and a second object that works from an older copy is refused instead of writing a forgotten memory back. The full contract is in [`INTEGRATING.md`](INTEGRATING.md).

A cloud that serves many users keeps one state per user. Every pairing generates its own key pair and inbox, so nothing on the relay links one user's inbox to another's (§7.1).

**Still to build**

| SDK | For | Note |
|---|---|---|
| Kotlin, Swift | Native phone apps | The app placement. Flutter apps use the Dart SDK. |
| C | Microcontrollers | Checking a signature needs the received object in canonical form (RFC 8785), including its number formatting. That is heavy on a small device. The spec has this as an open question (H14); the C SDK waits for it. |

## 7. A second computer, and other hosts for the node

**AI apps on a second computer.** A person with the same AI app on two computers has one home node (§2.2), on one of them. The other computer runs a **device bridge** (spec §5.11): toward the AI app it serves the six tools over stdio; toward the node it is a paired device of category `computer`, with one pairing per AI app, that serves reads from its cache and sends saves through the inbox. It works away from home, because the path goes through the relay. Asking the owner inside the conversation is not possible through a bridge; what needs the owner waits in the node's review queue. Not built yet.

**A home node on a NAS or a router.** Devices are unaffected: the node only needs outgoing internet access. Computers in the home connect with the bridge. Two things would be new: the interface must be reachable from another machine, with a real sign-in and an encrypted connection instead of today's per-start token on the loopback address; and keys live in a file or behind a passphrase. `pai-node run` is the first piece. The node has not been run on Linux yet.

## 8. Order of work

| Step | Result | Status |
|---|---|---|
| 1 | Relay | Done |
| 2 | Node pairing | Done |
| 3 | Node streams, backups with devices | Done |
| 4 | TypeScript SDK and simulated device | Done |
| 5 | Run-through of classes A, D and E | Done |
| 6 | Python SDK | Done |
| 7 | First real product: a maker's gateway pairs as a cloud | Not started. It changes another project and needs that project's go-ahead. |
| 8 | A public relay | Not started. Decided on 2026-11-24: PAI runs it in its own AWS account at `relay.painetwork.net`. Not deployed yet. |
| 9 | Phone SDKs (Dart first) | Dart done, not yet run on a phone. Kotlin and Swift not started. |
| 10 | Device bridge for a second computer | Not started |
| 11 | C SDK | Waits on H14 |

Class A is separate from this list. Real AI clients on this computer were first connected on 2026-11-28 (Codex and Claude Code); Windows is not tried yet.

## 9. Known limits

These are also in the README, with the spec questions they belong to.

- The node tells devices to delete and records their confirmations. Whether a maker's product really deletes depends on it following the protocol.
- A relay that withholds everything from a device cannot be detected by the node. The device's cache stops being used 7 days after the last message it processed, which bounds the harm. `unpaired` is sent once; the owner sees whether the device confirmed it.
- The relay cannot be changed while devices are paired, because the device `key_update` exchange is not built (§8.7).
- A device that was removed still knows the node's inbox. What it sends is dropped (H26).
- Pairing protects against a relay, not against someone who sees the code: whoever scans first can send the request, and the owner sees only what the device says about itself. The spec has this as an open question.
- No public relay exists. A node set up without a relay names a placeholder address. Until a default relay exists, a pairing by code has to be given the relay's address (H18).

## 10. Decisions

Taken by the project owner on 2026-11-20: the three placements with the cloud as default; the rules of section 3.1; the notice of section 3.2; building steps 1 to 5; passing the spec questions to the protocol's maintainers. On 2026-11-21: the order Python SDK, then phone SDKs, then the C SDK.

Settled by protocol commit `4a2acec` on 2026-11-23: saving without saying so on devices (section 3.3, H13).

Open with the project owner: who operates the default relay, on which host and domain.
