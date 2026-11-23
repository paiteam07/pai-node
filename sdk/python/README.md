# pai-device (Python)

The Device profile of PAI Protocol 0.1 for Python: pairing with a person's home node, the encrypted inbox, and the cache with its rules. It is what a maker's cloud service uses to read and propose a user's PAI memory.

It is a port of the TypeScript reference SDK in this repository (`src/device`) and behaves the same, message for message. The two keep their state in the same shape.

**Read first:** [docs/INTEGRATING.md](../../docs/INTEGRATING.md) ([中文](../../docs/INTEGRATING.zh-CN.md)). It says what a product must do, explains every event, and shows how to test on your own machine. This file only covers the package.

**Status:** pre-release, not published to a package index. There is no public relay yet, so this is for building and testing an integration, not for shipping one.

## Install

Python 3.11 or later. Two dependencies: PyNaCl (libsodium) and jsonschema.

```bash
pip install -e sdk/python
```

## Use

```python
from pai_device import PaiDevice, FileStorage

device = PaiDevice(FileStorage("users/123.json"), kind="cloud", device_category="ai_desk_device",
                   maker="Example Maker", model="Desk One", name="Desk One")
device.pair([{"category": "preference.*", "actions": ["read", "propose"]}], invitation="pai-pair:...")

result = device.sync()                      # at the start of a conversation, and at least every 24 hours
for event in result["events"]:
    ...                                     # act on each one; "purge" means delete from every copy you keep
device.handled(result["token"])             # only now are the events dropped and deletions confirmed to the node

text_for_the_prompt = device.context()
```

| Call | Does |
|---|---|
| `PaiDevice(storage, kind=, device_category=, maker=, model=, name=, ...)` | Opens the end point for one user with the state the storage holds |
| `pair(request, invitation=)` or `pair(request, code=, relay=)` | Answers an invitation and sends the pairing request |
| `sync()` | Fetches, checks, applies and sends. Returns `{"events": [...], "token": n, "problem": None or text}` (the key `problem` is always there; the TypeScript SDK leaves it out when there is none) |
| `handled(token)` | Confirms that the product acted on the events of the result that carried this token, and on no others |
| `memories()`, `search(query, limit)`, `context(limit=, categories=)` | Read the cache |
| `propose(list)`, `forget(id=)` or `forget(slot=)` | Send a request. The answer comes as a `result` event |
| `status`, `device_id`, `grants` | `"unpaired"`, `"waiting"` or `"paired"`; the id and access once paired |
| `cache_current` | False once nothing has been heard from the node, in order, for 7 days. The cache is then not used: the read calls return nothing, and `sync()` reports `cache_stale` |
| `unpair()` | Forgets the pairing, the keys and the cache on this side. Returns what `sync()` returns; if the end point was paired, the events end with the instruction to delete everything |

The calls are synchronous and may be made from several threads. Calls that talk to the relay run one at a time; `memories()`, `search()`, `context()` and the properties do not wait for them. In an `asyncio` service, run the calls with `asyncio.to_thread`.

Errors: `DeviceError` for something the caller did that cannot be done (its message can be shown to a person), `RelayError` from `pair()` when the relay cannot be reached or refuses, and `StaleStateError`, which a storage raises and a caller never sees: the device turns it into a `DeviceError`.

Options of the constructor:

| Option | For |
|---|---|
| `allow_relay` | A function that decides which relay addresses this end point connects to. The default accepts public `https` host names only. A service that runs next to other services should pass its own rule. |
| `default_relay` | The relay that holds pairing-code invitations, until PAI operates one |
| `dev_map` | A relay under test on a loopback address: `parse_dev_map(os.environ["PAI_RELAY_DEV_MAP"])` |
| `now` | A clock in milliseconds, for tests |

Storage is any object with `load()` and `save(state)`. `save` must be durable when it returns, and must raise `StaleStateError` unless `state["rev"]` is exactly one above the `rev` of what is stored: there is one live instance per stored state, and this check is what stops a second one from writing an old cache back. The guide's section 9 explains both rules. `FileStorage` writes one file, readable only by its owner, forced to disk before it replaces the old one, and checks the revision under a file lock (`flock`; on Windows a byte-range lock, which has not been tested). `SqliteStorage(path, user_id)` keeps one row per user in a SQLite file, with the revision checked in the same transaction as the write; it is what a service that already has a SQLite file uses, and a model for the same table in another database. `MemoryStorage` is for tests. The state holds private keys.

`examples/service_memory.py` shows the SDK inside an asyncio service: one end point per user, every call that can wait run in a thread, the prompt text read from the cache, a background task that syncs every user, and events acted on before they are confirmed.

## How it is checked

```bash
cd sdk/python
python -m venv .venv && .venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -t .
```

| Tests | What they check |
|---|---|
| `tests/test_wire.py` | Canonical JSON against RFC 8785 and against how ECMAScript writes numbers; the protocol's own vectors for pairing codes and for binding an answer to its request; envelopes; signatures; that schema patterns, dates and numbers are read as ECMAScript and the node's validator read them; the nesting limit; relay addresses |
| `tests/test_device.py` | The device's rules against a small node and a relay in memory: each check on a pairing confirmation and on a decline, ordering, forgeries, gaps and snapshots, a replayed snapshot, limits, grants and expiry with the relay down, events that survive a crash, `handled(token)`, a second instance on the same state, reads during a slow sync, resending, a new node key |
| `tests/test_relay.py` | The relay client against local servers that misbehave: an answer that trickles, no answer, answers that are not HTTP or not the expected JSON, redirects, oversized answers, `Retry-After` values, proxy settings in the environment |
| `tests/test_storage.py` | `FileStorage`: makes its folder, keeps the file private, accepts only the next revision, and leaves the old state whole when a save fails |
| `tests/test_interop.py` | This SDK against the reference node and relay as separate processes: pairing by QR text and by code, reading, proposing, forgetting with confirmation, a withdrawn grant, removal, a declined request, and following the node to a new computer. Needs Node.js and `npm run build` in the repository root; skipped otherwise |

## Where the protocol files come from

`src/pai_device/protocol/` holds copies of the protocol's schemas, written by `scripts/sync-protocol.mjs` in the repository root from the same commit as the node's own copy (`SOURCE.json` names it). They are never edited by hand. `pai_device.PROTOCOL_COMMIT` gives the commit at run time.

## Not in this SDK

`listen` (it fetches when asked; a server fetches when a conversation starts and at least daily), device key rotation, following a node to another relay, the Device Passport, and the device bridge. The same is true of the TypeScript SDK, except that it has `listen` in its relay client.
