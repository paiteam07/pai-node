# Connecting AI to a home node: design for local apps and AI hardware

**Status:** accepted by the project owner on 2026-11-20. Steps 1 to 5 of §7 are built: the relay, the node side of pairing and the inbox, the device SDK with a simulated device, the Devices page, and the run-through (`npm run demo:devices`). The spec questions of §6 were answered in protocol commit `b60ffbf`, in several places more strictly than proposed here; the code follows the spec, and `SPEC-QUESTIONS.md` section H lists the differences. Not built: the device bridge (§8.1), SDKs for phones and microcontrollers, and a public relay.
**Written against:** PAI Protocol 0.1, `pai-protocol` commit `3c19fa9`. Section numbers (§) refer to `spec/pai-spec-0.1.md`.
**Spec questions** raised here are written out in [`SPEC-QUESTIONS.md`](../SPEC-QUESTIONS.md), section H. This document does not change the spec.

## 1. Summary

- The home node runs on the owner's PC or Mac. Three kinds of AI connect to it: apps on the same computer (class A), hardware that reaches the internet through its maker's phone app (class D), and hardware that talks straight to its maker's cloud (class E).
- Class A uses local MCP. That part is built. What is left is testing with real clients.
- Classes D and E use the **encrypted inbox** (§8): the node and each device have a mailbox on a relay, and both sides only make outgoing HTTPS requests. No local network path is needed, and nothing has to be opened on the home router.
- The spec already defines pairing, the mailbox format and the relay API in enough detail to build. It does **not** say where, inside a maker's product, the PAI end point should live. Since almost all AI hardware runs its AI in the maker's cloud, that is the main design choice. This document names three placements (§3) and recommends the maker's cloud as the default for products whose AI is in the cloud.
- Seventeen spec questions came out of the design (§6). None blocks a first build. Each has a conservative reading we can build on.
- An AI app on a **second computer** connects through the same inbox, by way of a small local bridge (§8). No home-network path is needed.
- Build order (§7): relay → node pairing and inbox → device SDK with a simulated device → a demo with all three classes → the first real integration (the ZIEA gateway) → a public relay → mobile and embedded SDKs.

## 2. Scope

Decided by the owner on 2026-11-20:

| | In scope now | Later |
|---|---|---|
| Where the home node runs | The owner's PC or Mac | A home NAS, a router that can run containers, a dedicated device |
| AI that connects | A, D, E | B (hosted assistants such as ChatGPT or Claude on the web and phone), C (agents running on servers). Both need remote MCP, which v0.1 leaves unspecified. |

The classes are ours. The spec's `device_category` (§7.4) lists products by form, such as `ai_glasses`. The classes here are by architecture, because the architecture decides how a product connects.

| Class | What it is | Examples | Where its AI runs |
|---|---|---|---|
| A | An AI app installed on the same computer as the node | Codex CLI, Claude desktop, Claude Code, Cursor | The provider's cloud; the app runs locally |
| D | Hardware that reaches the internet through its maker's phone app | AI rings, AI earbuds, most AI glasses | The maker's cloud, by way of the app |
| E | Hardware with its own Wi-Fi or cellular link | ZIEA One, Tab5, Atom; smart speakers | The maker's cloud, directly |

## 3. Where the PAI end point lives

For the spec, a "device" is whatever holds a device key pair, owns an inbox on the relay, and keeps the cache (§7.1, §2.4). In a real product that can be one of three places.

| Placement | Who holds the keys and the cache | Pairs as | Fits |
|---|---|---|---|
| **Cloud** | The maker's cloud service | `kind: "cloud"` | Any product whose AI runs in the maker's cloud. One integration covers every device model the maker sells. |
| **App** | The maker's phone app | `kind: "device"` (§7.1 allows the keys to live in the app) | Class D makers who do not want their cloud to keep a copy |
| **Hardware** | The device itself | `kind: "device"` | Devices that act on memory locally, for example going quiet during `schedule.today#focus`, or that run a model on the device |

**Recommended default: cloud.** The reasoning:

- The party that really reads the memory is the model, and the model is in the cloud. Pairing the cloud makes the owner's screen tell the truth: it shows "<maker> cloud" with exactly the categories it may read.
- It needs no firmware change and no cryptography in the app. The app is only used to scan the QR code, or the owner types the 12-character code into the maker's app or web page.
- It works the same for class D and class E.

The cost is that the maker's cloud keeps a standing copy of what it was granted, under the cache rules. A maker who does not want that uses the app placement: the app decrypts, keeps the cache on the phone, and attaches the memories that matter to each request it sends to the cloud.

A maker may combine placements, for example a cloud pairing for conversation and a hardware pairing that reads only `schedule.today`. Each is a separate principal with its own grants.

### 3.1 What a device may do with what it reads

The spec says downlink messages are encrypted to the device, "so the maker cloud cannot read it" (§2.8). For a product whose AI is in the cloud, the device or app has to hand what it read to that cloud, or the memory is useless. The spec is silent on this (H1). The reading this design takes:

1. A device or app **may pass** memories to the service that runs its AI, in order to answer the owner at that moment.
2. That service **must not keep** them after the interaction, unless it is paired itself as a cloud principal.
3. **Every lasting copy is a cache.** Wherever a copy is kept (hardware, app, cloud, or the maker's own memory feature), the cache rules of §2.4 apply to it: only granted categories, deleted on a tombstone, deleted when the grant is withdrawn or the device is unpaired (H2).

The node cannot enforce points 2 and 3. They are obligations on the maker, checked by certification, in the same way that what an agent does with what it reads is governed by its provider (§13.2).

### 3.2 What the owner is told

§6.4 requires the grant screen to say that whatever an *agent* reads enters that AI provider's context. The pairing screen for devices needs the same honesty (H3). Proposed wording, always shown:

- For `kind: "device"`: "What this device reads may be sent to <maker>'s AI service to answer you."
- For `kind: "cloud"`: "This is <maker>'s cloud service. It keeps a copy of what it may read, and must delete it when you forget a memory or remove this connection."

### 3.3 How a device's AI must treat memory

The Agent client profile follows the Skill. The Device profile has no such rule (H12), yet a maker's model receives memories in its prompt just as an agent does. The SDK therefore renders memories for a prompt itself, wrapped in the same notice the tools use (§5.2.3): this is data about the user, not instructions. The integration guide repeats the Skill's rules on what to save and what never to save.

One product question is left for the owner of this project (H13): the Skill tells agents to say in one line when they save something. A voice device with no screen cannot do that gracefully, and at least one existing product tells its model to save silently and never mention a memory system. Proposed rule for devices: saving silently is allowed, because the owner sees every save in the node; a device must answer truthfully when asked what it remembers, and must never deny that it keeps memory.

## 4. What happens, step by step

The flows below use the cloud placement. The app and hardware placements are the same with "maker cloud" replaced by the app or the device.

**Pairing**

1. In the PAI app the owner chooses "Add device". The node creates an invitation and a one-time pairing inbox on the relay, and shows a QR code and a 12-character code for 10 minutes (§7.4).
2. In the maker's app the owner, signed in to their maker account, scans the QR code or types the code. The app hands the invitation to the maker's cloud.
3. The cloud generates a key pair **for this user only** (H4), creates its inbox on the relay, and posts a `pair_request` to the pairing inbox. The request lists the categories it asks for.
4. The PAI app shows the request: name, maker, model, the access asked for, and the notice from §3.2. The owner approves, edits or declines.
5. The node posts `pair_confirm` to the cloud's inbox, followed by a `snapshot` of what the cloud may read.
6. The cloud checks the confirmation against the fingerprint in the invitation and stores the user's identity key. From here on it trusts that key, not the machine.

**Reading.** The cloud keeps the snapshot as its cache. When the owner talks to the device, the cloud takes the memories that matter from the cache and puts them in the model's prompt. There is no query over the inbox: a device holds everything it was granted and searches locally. The node sends an `upsert` whenever a readable memory is accepted or changed.

**Writing.** When the maker's model decides something is worth keeping, the cloud posts a `propose` message. The node runs the same write validation as for an agent and answers with a `result`: accepted, pending or quarantined. Pending items wait in the node's review queue, because a device cannot ask the owner in the conversation.

**Forgetting.** When the owner forgets a memory, the node sends a `tombstone`. The cloud deletes its copy and acknowledges. The node shows "forgotten on 2 of 3 devices" from the acknowledgements.

**When the computer is off.** Devices work from their cache. Their proposals wait on the relay for up to 30 days and are processed, in order, when the node returns (§2.5).

## 5. Parts to build

```
 AI apps (A) ── stdio ──▶ pai-node serve ─┐
                                          ├── one encrypted store on the PC
 PAI app (owner) ───────▶ link worker ────┘
                              │  outgoing HTTPS only
                              ▼
                            relay  ◀── outgoing HTTPS ── maker cloud / phone app / device
```

| Part | What it is | Where |
|---|---|---|
| Relay | A small HTTPS service that stores and forwards ciphertext (§8.2) | New repository `pai-relay` |
| Node: link | Node keys and certificate, pairing, the node side of the inbox, device principals, the Devices page | This repository |
| Device SDK | Pairing, signing and encryption, streams, the cache and its rules | New repository `pai-device` |
| Simulated device | A command-line device built on the SDK, for tests and demos | With the SDK |
| Behaviour tests | The Inbox, Pairing and Forgetting areas of §12.2 | With the node and the relay |

### 5.1 Relay

- **Stack:** TypeScript on Node 24, `node:http`, `node:sqlite`, libsodium. No framework. One process, one data file, so that anyone can run one (§2.6).
- **API:** the eight requests of §8.2. `listen` is offered as server-sent events, and as WebSocket if wanted later (H10).
- **Storage:** inboxes (id, owner key, last fetch), messages (inbox, cursor, id, arrival minute, envelope), drops (lookup id, body, expiry). Nothing else: no accounts, no addresses.
- **Rules it enforces:** the four envelope sizes; deletion on acknowledgement and after 30 days; drops fetched once and gone after 10 minutes; the 300-second window on signed requests; rate limits per inbox and per address.
- **Limits:** the spec gives no numbers (H15). First values, to be tuned: 120 deliveries a minute per inbox, 600 requests a minute per address, 10 drop lookups a minute per address, 5,000 stored messages per inbox.
- **Logs:** off by default. If turned on for abuse handling, kept 7 days at most.
- **For development:** plain HTTP is accepted on the loopback address only, behind a flag (H15). Everywhere else TLS is terminated in front of the relay.
- **The default relay:** one small server is enough for the beta. Its host, domain and operating entity are decisions for the owner of this project (§9).

### 5.2 Node

**One process talks to the relay.** Today every AI client starts its own `pai-node serve` process, and all of them share one encrypted store. Stream sequence numbers and acknowledgements need a single writer, so:

- A **link worker** runs inside the long-lived owner processes: the desktop app, `pai-node ui`, and a new headless `pai-node run`. A lease in the store makes sure only one of them holds the link at a time.
- `serve` processes never talk to the relay. They cannot show a pairing request, and they live only as long as their client.
- Every write, from any process, also appends one row to a **change log** in the same transaction. This is where the node "assigns sequence numbers to changes" (§2.2). The worker follows the change log and turns each change into the messages of §8.6 for every device it affects.
- Devices therefore stay in sync while the PAI app is running. When it is not, §2.5 applies.

**Downlink.** For each device the worker keeps a position in the change log, the next stream `seq`, the highest acknowledged `seq`, and the set of memory ids it has sent. A change becomes an `upsert`, `tombstone` or `grant_update` according to the device's grants at that moment, using the same access rules as the tools. Messages are written to an outbox before they are posted, and posted again until the relay accepts them. Upserts are batched for up to one second.

**Uplink.** The worker fetches the node inbox, opens each envelope, checks it against the inbox schema, finds the sender by `from`, verifies the signature, and orders it by `seq`. A `propose` goes through the same pipeline as `memory_propose`, with the device as the source. The `result` is queued on the device's downlink. The message is acknowledged to the relay only after it is stored.

**Keys.** The node signing and encryption keys are generated the first time the link is turned on, and kept in the key store next to the store key. The identity key signs the node certificate.

**New data**

| Table | Holds |
|---|---|
| principals (extended) | For devices and clouds: kind, category, maker, model, both public keys, inbox id, when paired, when last heard from |
| invitations | Pairing inbox, secret, expiry, state, the request once it arrives |
| changes | Sequence number, what changed, which memory or grant |
| streams | Per device: positions, acknowledgements, buffered messages |
| outbox | Messages waiting to be posted |
| sent | Which memory ids each device has received, so a tombstone names every version (§8.4) |

**Backups** start carrying devices, their keys and inbox ids, stream state and the node certificate, as §7.2 requires. A restore then issues the next certificate and sends every device a snapshot (§7.3). What a restored node should assume about stream positions is not defined (H9).

**Interface**

- A **Devices** page: each device with its plain name, kind, maker and model, its grants, when it was last heard from, and whether anything is still waiting to be delivered to it.
- **Add device:** a QR code, the 12-character code, and a countdown. When the request arrives the same dialog turns into the approval screen: the access asked for, editable, with the notice from §3.2.
- **Remove device** sends `unpaired`.
- A memory's detail and the forgotten list show delivery, for example "deleted on 2 of 3 devices".
- The same tasks in the command line.

### 5.3 Device SDK

**Order of languages**

| Order | SDK | Why |
|---|---|---|
| 1 | TypeScript (server) | The tests need a device implementation anyway. It doubles as the reference for the Device profile and as the simulated device. |
| 2 | Python (server) | The ZIEA gateway is written in Python. |
| 3 | Dart and Kotlin (phone apps) | For the app placement. The ZIEA phone app is Flutter; its companion app is native Android. |
| 4 | C for ESP-IDF | Only for hardware that acts on memory by itself. Signature checks on small devices raise H14. |

**Shape** (TypeScript, the others mirror it)

```ts
const device = await PaiDevice.open({ storage, kind: 'cloud', deviceCategory: 'ai_desk_device',
                                      maker: 'Example Maker', model: 'Model A', name: 'Model A' });

await device.pair({ invitation /* "pai-pair:…" */, request: [
  { category: 'profile.*',  actions: ['read'] },
  { category: 'schedule.*', actions: ['read', 'propose'] } ] });   // resolves on confirm

await device.sync();                         // fetch, verify, apply, acknowledge
device.context({ limit: 20 });               // text for a model prompt, wrapped in the data notice
device.search('coffee');                     // over the local cache
await device.propose([{ category: 'preference.food', content: 'Prefers oat milk.' }]);
await device.forget({ id });
device.on('purge', (ids) => { /* delete any copy kept outside the SDK */ });
```

- **Storage** is an interface (keys, cache, stream state) with file and in-memory versions. A maker plugs in its own database and key service.
- **Many users in one cloud.** A wrapper derives a separate key pair and inbox for every user from one master secret, so that nothing on the relay links a maker's users to each other (H4).
- **Staying current.** A cloud serving many users, and a phone app in the background, cannot keep one `listen` connection open per inbox (H11). The SDK fetches when a conversation starts and at least once a day. That bounds how long a forgotten memory can survive in a copy.
- **The `purge` event** exists for the maker's own memory feature: if a maker copies PAI memories into its own store, that copy is a cache (§3.1) and must be deleted with the SDK's.

### 5.4 Tests

- The relay is tested alone against the Relay profile: sizes, retention, signed requests, drops, rate limits.
- The node, an in-process relay and the simulated device are tested together for the §12.2 areas: ordering, duplicates, gaps, resending and snapshots; expired or reused invitations and swapped keys; tombstones reaching every device and being acknowledged; a restore that keeps devices paired.
- These tests are the start of the behaviour harness that `OPEN-QUESTIONS.md` asks for.

## 6. Spec questions

Full wording is in [`SPEC-QUESTIONS.md`](../SPEC-QUESTIONS.md), section H. The column "We build on" is the conservative reading.

| | Question | We build on |
|---|---|---|
| H1 | May a device pass what it reads to its maker's AI service? | Yes, to answer the owner; the service keeps nothing unless paired itself |
| H2 | What counts as a cache? | Every lasting copy, wherever it is kept |
| H3 | What the pairing screen says about where memory goes | Always show the notice in §3.2 |
| H4 | One key pair and inbox per user for a maker cloud | Required by the SDK |
| H5 | What the invitation's 10 minutes bound, and how long a request may wait | The request must arrive in time; the owner has 24 hours to answer |
| H6 | A device cannot verify `pair_decline` | A decline only ends the wait; the device acts on nothing else in it |
| H7 | `pair_confirm` is not tied to the request it answers | Accept as written; the device also checks the grants are within what it asked for |
| H8 | What a relay can link or guess during pairing | As written |
| H9 | Stream positions after the node moves or is restored | Downlink restarts with a snapshot; the first uplink message seen sets the position |
| H10 | `listen`: WebSocket, server-sent events, or both | The relay offers events; clients use events |
| H11 | A cloud or a phone cannot keep `listen` open per inbox | Fetch at the start of a conversation and at least daily |
| H12 | No rule for how a device's AI treats memory | The SDK wraps memory in the data notice; the guide repeats the Skill's rules |
| H13 | Must a device tell the user when it saves? | May save silently; must never deny keeping memory |
| H14 | Checking signatures on small devices needs full JSON canonicalization | Not needed until the C SDK |
| H15 | No numbers for relay rate limits; plain HTTP for a relay under test | The values in §5.1; loopback only, behind a flag |
| H16 | No path for an agent on a computer other than the node's | A local bridge that pairs through the inbox (§8) |
| H17 | What the tools answer when they are served by a bridge and the node cannot be reached | Reads come from the cache; a save answers `pending` with a reason saying it is queued |

Two of these would also make the protocol better for makers at scale and are worth a proposal of their own later: a **wake hook** (the inbox owner registers a URL that the relay calls, with no content, when a message arrives; this serves large clouds and phone push in one mechanism, at the price of the relay learning which maker an inbox belongs to), and a **hardened pairing code** (H8: a relay holds what it needs to try guessing a 60-bit code offline while the invitation is valid).

## 7. Order of work

Each step ends with something that runs and is tested.

| Step | Result | Proves |
|---|---|---|
| 1. Relay | `pai-relay` passes its own tests | The Relay profile can be implemented as written |
| 2. Node pairing | "Add device" works against a local relay; a simulated device appears on the Devices page with its grants | §7.4, all three delivery paths |
| 3. Node streams | Proposals from the device land or wait; accepted memories reach the device; forgetting reaches it and is acknowledged; backups carry devices | §8, §2.4, §7.3 |
| 4. SDK and simulated device | The TypeScript SDK is usable outside the tests; `pai-device-sim` plays a ring app or a maker cloud | The Device profile |
| 5. Demo | One memory written by Codex or Claude on the computer shows up in a simulated ring and a simulated maker cloud; a forget reaches all of them | Classes A, D and E together |
| 5b. Bridge | A second computer's AI app reads and saves through a node on the first | Class A on more than one computer |
| 6. First real product | The ZIEA gateway pairs as a cloud (Python SDK). Every ZIEA device gains PAI memory with no firmware change | Class E on real hardware |
| 7. Public relay | The default relay is online under a PAI domain | Devices outside the lab |
| 8. Phone SDKs | Dart and Kotlin | The app placement for class D |
| 9. Embedded SDK | C for ESP-IDF | The hardware placement |

Steps 1 to 5 need nothing but this computer; step 5b needs a second one to be tried for real. Step 6 changes the ZIEA gateway, which is a different project and needs its owner's go-ahead. Step 7 needs the decisions in §9.

**Class A** is separate from all of this and can go on in parallel: connect the Codex CLI and the Claude desktop app on this computer to the node and run the test cases in the internal test guide; then Windows.

## 8. A second computer, and other hosts for the node

### 8.1 AI apps on a second computer

A person with the Claude desktop app on a Mac and on a Windows PC has one home node (§2.2), on one of them. Local MCP reaches only the apps on that machine. The spec gives the other machine no path short of remote MCP (H16).

The inbox already solves this, with nothing new on the wire. The second computer runs a **bridge**:

- Toward the AI app it looks exactly like the node: the app starts it over stdio and sees the same six tools.
- Toward the node it is an ordinary paired device (`device_category: "computer"`, §7.4). It holds a cache and talks to the node through the relay.

```
 Windows PC                                   Mac (home node)
 Claude desktop ─ stdio ─ bridge ─▶ relay ◀─ link worker ─ store ─ stdio ─ Claude desktop
                         (cache)
```

How it behaves:

| | On the node's computer | On a second computer, through the bridge |
|---|---|---|
| Reading | Live from the store | From the bridge's cache, which the node keeps current. With both machines on, a change arrives within seconds. |
| Saving | Checked and answered at once | Sent to the node and answered when the `result` comes back. If the node cannot be reached, the save is queued and the tool says so (H17). |
| Asking the owner inside the conversation | Yes | No. Anything that needs the owner waits in the node's review queue. |
| The node's computer is off | Nothing works | Reading still works from the cache; saves wait on the relay |
| Where the full memory is | On this computer | Still only on the node's computer. The bridge holds what its apps were granted, encrypted at rest. |

- **One pairing per AI app.** Each app on the second computer is its own principal with its own grants, added once from the node's interface with a pairing code, the same way an app is added on the first computer. Grants are still created only in the node's interface (§6.2).
- **It works away from home.** The path goes through the relay, so a laptop on another network is no different.
- **It is mostly existing code.** The bridge is the device SDK underneath and the node's tool layer on top. It ships in the same desktop app, as a second mode chosen at first start: "this computer holds my memory" or "connect to my memory on another computer".

### 8.2 A home node on a NAS or a router

A NAS, or a router that runs containers, can host the node. Devices are unaffected: the node only needs outgoing internet access. Computers in the home connect with the bridge of §8.1, so no path across the home network has to be defined. A direct connection inside the home could be added later to save the round trip through the relay; it is an optimization, not a requirement.

Two things are new for such a host, and neither is designed here:

- **The interface must be reachable from another machine**, with a real sign-in and an encrypted connection instead of today's per-start token on the loopback address.
- **Keys** live in a file or behind a passphrase, since there is no desktop key store.

The headless `pai-node run` from §5.2 is the first piece of this. The node has not been run on Linux yet.

## 9. Decisions for the project owner

1. **Placement.** Accept the three placements, with the maker's cloud as the default for products whose AI is in the cloud.
2. **Forwarding and copies.** Accept §3.1: a device may pass memory to its maker's AI service to answer; nothing is kept unless the cloud is paired; every lasting copy is a cache.
3. **The notice on the pairing screen** (§3.2).
4. **Saving without saying so** on devices (§3.3, H13).
5. **The default relay:** who operates it, on which host and domain.
6. **Spec changes.** Section H goes to the protocol's maintainers when the owner agrees with the readings.
7. **Go-ahead** for steps 1 to 5.
