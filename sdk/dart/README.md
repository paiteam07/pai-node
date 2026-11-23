# pai_device (Dart)

The Device profile of PAI Protocol 0.1 for Dart and Flutter: pairing with a person's home node, the encrypted inbox, and the cache with its rules. It is what a maker's phone app uses to read and propose a user's PAI memory, for the app itself or for the hardware it speaks for (a ring, glasses, earbuds).

It is a port of the TypeScript reference SDK in this repository (`src/device`) and behaves the same, message for message. The three SDKs (TypeScript, Python, Dart) keep their state in the same shape.

**Read first:** [docs/INTEGRATING.md](../../docs/INTEGRATING.md) ([中文](../../docs/INTEGRATING.zh-CN.md)). It says what a product must do, explains every event, and shows how to test on your own machine. This file only covers the package.

**Status:** pre-release, not published to pub.dev. There is no public relay yet, so this is for building and testing an integration, not for shipping one. It has been run on the Dart VM on macOS only; it has not yet been run inside a Flutter app on a phone.

## Install

Dart 3.13 or later. One dependency: [`sodium`](https://pub.dev/packages/sodium) (libsodium), which builds its native library with Dart's build hooks.

```yaml
dependencies:
  pai_device:
    path: path/to/pai-node/sdk/dart
```

The package uses `dart:io`, so it runs in Flutter apps for iOS, Android and desktop, and on the Dart VM. It does not run in a browser.

## Use

```dart
import 'package:pai_device/pai_device.dart';

final device = await PaiDevice.open(
  storage: myStorage,
  profile: const DeviceProfile(kind: 'device', deviceCategory: 'ai_wearable', maker: 'Example Rings', model: 'Ring 2', name: 'My ring'),
);

// 1. Pair, with what the person scanned.
await device.pair([
  {'category': 'schedule.*', 'actions': ['read', 'propose']},
  {'category': 'preference.*', 'actions': ['read']},
], invitation: scannedText);

// 2. Sync: when the app comes to the front, at the start of a conversation, and at least every 24 hours.
final result = await device.sync();
for (final event in result.events) {
  if (event['type'] == 'purge') await deleteFromEverythingWeKeep(event['ids']); // 'all' means everything from this user
}
await device.handled(result.token); // only now are the events dropped and deletions confirmed to the node

// 3. Use memory.
final textForThePrompt = device.context(limit: 20);

// 4. Propose.
final ref = await device.propose([{'category': 'preference.travel', 'content': 'Prefers window seats.'}]);
```

| Call | Does |
|---|---|
| `PaiDevice.open(storage:, profile:, ...)` | Opens the end point for one user with the state the storage holds |
| `pair(request, invitation:)` or `pair(request, code:, relay:)` | Answers an invitation and sends the pairing request |
| `sync()` | Fetches, checks, applies and sends. Returns a `SyncResult` with `events`, `token` and `problem` (null when there is none). Besides the events of the guide it reports `cache_stale`, `cache_current` and `unanswered` |
| `handled(token)` | Confirms that the product acted on the events of the result that carried this token, and on no others |
| `memories()`, `search(query, limit)`, `context(limit:, categories:)` | Read the cache. They do not wait for anything, and return nothing while `cacheCurrent` is false |
| `propose(list)`, `forget(id:)` or `forget(slot:)` | Send a request. The answer comes as a `result` event |
| `status`, `deviceId`, `grants` | `'unpaired'`, `'waiting'` or `'paired'`; the id and access once paired |
| `cacheCurrent` | Whether the cache may be used: the node was heard from, in order, within the past 7 days |
| `unpair()` | Forgets the pairing, the keys and the cache on this side. Returns what `sync()` returns; if the end point was paired, the events end with the instruction to delete everything |

Events and memories are JSON maps (`Map<String, dynamic>`) with the fields the guide lists.

**A cache that is no longer current.** A cache is current for 7 days after the last message from the node that was processed in order. After that `cacheCurrent` is false, the reads return nothing, and `sync()` reports `cache_stale` once: stop using every copy of this user's memories. `sync()` also asks the node for its whole state. When the node is heard from again, `sync()` reports `cache_current`, and the memories can be read again with `memories()`.

**A request without an answer.** A proposal or a forget request is sent again after an hour, then at growing intervals, at least once a day. After 30 days without an answer it is given up, and `sync()` reports `{'type': 'unanswered', 'ref': id}`: its outcome is not known.

**Removed by the owner.** When the node sends `unpaired`, the cache is emptied at once, `status` becomes `'unpaired'`, and `sync()` returns the instruction to delete everything, followed by `unpaired`. The keys stay until `handled(token)`: only then is the node sent the acknowledgement that the deletions were done, and the keys and the inbox are deleted. If the relay cannot be reached at that moment, the next `sync()` sends it. `pair()` can be called again at any time.

Calls that change state (`pair`, `sync`, `handled`, `propose`, `forget`, `unpair`) run one at a time, in the order they were made.

`search()` lower-cases text with Dart's rules. For a handful of characters (the Turkish dotted capital I, for one) they differ from JavaScript's, so the same query can match in one SDK and not in another.

Errors: `DeviceError` for something the caller did that cannot be done (its message can be shown to a person), `RelayError` from `pair()` when the relay cannot be reached or refuses, and `StaleStateError`, which a storage throws and a caller never sees: the device turns it into a `DeviceError`.

Options of `open`:

| Option | For |
|---|---|
| `allowRelay` | A function that decides which relay addresses this end point connects to. The default accepts public `https` host names only |
| `defaultRelay` | The relay that holds pairing-code invitations, until PAI operates one |
| `devMap` | A relay under test on a loopback address: `parseDevMap('https://relay.pai.test=http://127.0.0.1:4725')` |
| `now` | A clock in milliseconds, for tests |
| `relayFactory` | Replaces the relay client, for tests |

## Storage

Storage is any object that implements `DeviceStorage`: `load()` and `save(state)`. `save` must be durable when it completes, and must throw `StaleStateError` unless `state['rev']` is exactly one above the `rev` of what is stored: there is one live instance per stored state, and this check is what stops a second one from writing an old cache back. The guide's section 9 explains both rules.

The state holds private keys. In a phone app, keep it where the platform protects it: for example the state encrypted in a file, with the encryption key in the Keychain or the Android Keystore. Two storages come with the package:

- `MemoryStorage`, for tests.
- `FileStorage(path)`, for command-line tools and for trying things out. One file, written beside the old one, forced to disk and then moved into place, with the revision checked under a file lock. Its limits: it does not encrypt; the file is made readable by its owner only on macOS and Linux (on a phone it is as private as the app's own folder, and no more); Dart cannot force the folder to disk, so after a power failure the newest save may be missing; and its lock works between Dart processes only, so a file is used by one SDK at a time.

**Size and speed.** Every save writes the whole state, and the SDK copies it once before handing it to the storage. A sync saves once per page of messages and once at its end. With a small cache this is not noticeable. The limits on what a node can make an end point hold are the same as in the server SDKs (50,000 memories, 64 MiB), and near them a sync takes several hundred milliseconds on a laptop and several times the cache in memory. An app keeps its cache small by asking only for the categories it uses, and calls `sync()` where a pause does no harm; running the SDK in its own isolate is the app's choice.

## On a phone

- Call `sync()` when the app comes to the front and when a conversation starts. An app that the system has suspended cannot sync; the rule that deletions arrive within a day is then met the next time the app runs. A product whose hardware keeps copies of memories must delete them when its app next learns of a `purge`.
- Pairing by QR code: scan with any scanner package and pass the text to `pair`. The text starts with `pai-pair:`.
- The pairing-code path (`code:`) runs a deliberately slow key derivation (Argon2id with 2 MiB of memory) on the calling isolate. It has not been timed on a phone.

## How it is checked

```bash
cd sdk/dart
dart pub get
dart test
```

| Tests | What they check |
|---|---|
| `test/wire_test.dart` | The wire layer against `test/vectors.json`: what the reference implementation computes for the same inputs. Canonical JSON (more than 1,600 cases, including numbers as ECMAScript writes them), encodings, envelopes the reference sealed, signatures, relay addresses and request signatures, what a pairing code derives, invitations, drops, requests, confirmations, declines, certificates, stream messages, dates, and the verdict of the reference's schema validator on 7,361 changed objects |
| `test/device_test.dart` | The device's rules against a small node and a relay in memory: the same tests as the Python SDK's `tests/test_device.py` |
| `test/relay_test.dart` | The relay client against local servers that misbehave |
| `test/storage_test.dart` | `FileStorage` |
| `test/interop_test.dart` | This SDK against the reference node and relay as separate processes. Needs Node.js and `npm run build` in the repository root; skipped otherwise |

`test/vectors.json` is written by `scripts/make-sdk-vectors.mjs` in the repository root, from the reference implementation at one protocol commit. It is never edited by hand. A test checks that it was made for the commit this package embeds.

## Where the protocol files come from

`lib/src/protocol_data.dart` holds the protocol's schemas as text, written by `scripts/sync-protocol.mjs` in the repository root from the same commit as the node's own copy. It is never edited by hand. `protocolCommit` gives the commit at run time.

The schemas are read by a validator written for exactly the JSON Schema keywords those files use (`lib/src/schema.dart`). A keyword it does not know stops the program when `PaiDevice.open` loads the schemas, so a newer schema can never be half understood.

## Not in this SDK

`listen` (it fetches when asked), keeping a connection to the relay open between requests (each request connects anew), device key rotation, following a node to another relay, the Device Passport, the device bridge, and a storage that uses the platform's key store. Browsers are not supported.
