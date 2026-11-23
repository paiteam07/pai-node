/// The Device profile (spec 12.1): pairing, signing and encryption, streams,
/// and the cache with its rules (spec 2.4).
///
/// One [PaiDevice] is one end point for one user: a piece of hardware, a
/// maker's phone app, or a maker's cloud acting for one user. Every pairing
/// generates its own keys and its own inbox, so nothing on the relay links
/// one pairing to another.
///
/// This is a port of the TypeScript reference SDK in the same repository
/// (src/device/device.ts) and behaves the same, message for message. The two
/// keep their state in the same shape.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'base32.dart';
import 'crypto.dart';
import 'envelope.dart';
import 'jcs.dart';
import 'message.dart';
import 'pairing.dart';
import 'protocol_data.dart';
import 'relay.dart';
import 'schema.dart';
import 'storage.dart';
import 'taxonomy.dart';
import 'time.dart';

const int _minute = 60000;
const int _hour = 60 * _minute;
const int _day = 24 * _hour;

/// The limits an end point keeps. The same numbers as in the other SDKs.
abstract final class DeviceLimits {
  /// How long to wait for the owner's answer to a pairing request (spec 7.4).
  static const int pairingWaitMs = _day;

  /// A downlink gap older than this asks the node for a snapshot (spec 8.5).
  static const int downlinkGapMs = _hour;

  /// So does having heard nothing for this long (spec 8.5).
  static const int silenceMs = 30 * _day;

  /// An unanswered propose or forget is sent again after this long, with the same id and seq (spec 8.5).
  static const int resendMs = _hour;

  /// It goes on resending at growing intervals, at least this often, and gives up after [giveUpMs] (spec 8.5).
  static const int resendAtLeastMs = _day;
  static const int giveUpMs = 30 * _day;

  /// A cache is current for this long after the last downlink message processed in order (spec 8.5, "Freshness").
  static const int freshMs = 7 * _day;

  /// How far the clock may read behind the last message's time before the cache's age counts as unknown.
  static const int clockSkewMs = 5 * _minute;
  static const int bufferedMessages = 64;
  static const int pagesPerSync = 20;

  /// Bounds on what a node can make this end point hold.
  static const int cacheEntries = 50000;

  /// In bytes of canonical JSON: one memory, and the whole cache.
  static const int memoryBytes = 32 * 1024;
  static const int cacheBytes = 64 * 1024 * 1024;
  static const int snapshotParts = 512;

  /// With this many events waiting for the product to confirm, sync() fetches nothing more until it has.
  static const int pendingEvents = 20000;

  /// The same, counted in memory ids those events name: one event can name many.
  static const int pendingIds = 200000;
}

/// Something the caller did cannot be done. The message can be shown to a person.
class DeviceError implements Exception {
  DeviceError(this.message);
  final String message;
  @override
  String toString() => message;
}

/// What the product is, as the owner will see it before approving.
class DeviceProfile {
  const DeviceProfile({required this.kind, required this.deviceCategory, required this.maker, required this.model, required this.name});

  /// `device` for hardware or the app that speaks for it, `cloud` for a maker's cloud service.
  final String kind;

  /// One of the protocol's device categories, for example `ai_wearable`.
  final String deviceCategory;
  final String maker;
  final String model;
  final String name;
}

/// What [PaiDevice.sync] and [PaiDevice.unpair] return.
class SyncResult {
  SyncResult(this.events, this.token, [this.problem]);

  /// Everything the product has not confirmed yet, oldest first, including
  /// events from earlier calls. Act on them, then call
  /// [PaiDevice.handled] with [token]: only then are they dropped, and only
  /// then does the node hear that deletions were done.
  final List<Map<String, dynamic>> events;

  /// Names exactly these events.
  final int token;

  /// Set when the sync could not finish: `unreachable`, `relay_<status>`, or
  /// `events_not_handled`. State is saved; call sync again later.
  final String? problem;
}

typedef _Json = Map<String, dynamic>;

T _clone<T>(T value) => jsonDecode(jsonEncode(value)) as T;

_Json _fresh([List<dynamic>? events]) =>
    {'format': 'pai-device-state', 'v': 1, 'down_last': 0, 'down_buffer': <dynamic>[], 'acked': 0, 'up_seq': 0, 'queue': <dynamic>[], 'cache': <String, dynamic>{}, 'events': events ?? <dynamic>[]};

/// Whether a memory's own end has passed. A time that cannot be read (a leap
/// second, for one) counts as past: a memory is never kept alive by a value
/// nobody can interpret.
bool _isExpired(Map<String, dynamic> memory, int nowMs) {
  final until = memory['valid_until'];
  if (until == null) return false;
  final ms = parseTime(until);
  return ms == null || ms <= nowMs;
}

final RegExp _lineEnds = RegExp('[\u0085  ]');

/// Text from a memory as one quoted line. JSON escaping takes care of quotes
/// and control characters; the three other characters that software treats as
/// line ends are escaped as well.
String _oneLine(String text) => jsonEncode(text).replaceAllMapped(_lineEnds, (m) => '\\u${m.group(0)!.codeUnitAt(0).toRadixString(16).padLeft(4, '0')}');

/// A relay address the person or an invitation gave, checked. A bad one is the caller's to show, not a network failure.
String _relayAddress(Object? url) {
  try {
    return normalizeRelayUrl(url);
  } on RelayError {
    throw DeviceError('The relay address is not valid. It must start with https://');
  }
}

/// Whether two relay addresses are the same usable https address. An address
/// this end point would not connect to is never the same as anything.
bool _sameRelay(Object? a, Object? b) {
  try {
    return normalizeRelayUrl(a) == normalizeRelayUrl(b);
  } on RelayError {
    return false;
  }
}

// One Han character, or a run of letters and digits.
final RegExp _words = RegExp(r'\p{Script=Han}|[\p{L}\p{N}]+', unicode: true);

class PaiDevice {
  PaiDevice._(this._storage, this._profile, this._state, this._clock, this._devMap, this._defaultRelay, this._allowRelay, this._relayFactory);

  final DeviceStorage _storage;
  final DeviceProfile _profile;
  final int Function() _clock;
  final Map<String, String> _devMap;
  final String? _defaultRelay;
  final bool Function(String url) _allowRelay;
  final RelayApi Function(String url) _relayFactory;
  final Map<String, RelayApi> _clients = {};
  _Json _state;
  bool _inboxReady = false;
  Future<void> _busy = Future.value();

  /// Opens the end point for one user with the state the storage holds.
  ///
  /// [allowRelay] decides which relay addresses this end point will connect
  /// to: an invitation names its relay, and a service that accepts
  /// invitations from its users must not let them point it at its own
  /// network. The default accepts public host names only. [defaultRelay] is
  /// the relay that holds pairing-code drops (spec 7.4); until PAI operates
  /// one, a pairing by code has to be given the address. [devMap] is for a
  /// relay under test (see [parseDevMap]). [relayFactory] replaces the relay
  /// client, for tests.
  static Future<PaiDevice> open({
    required DeviceStorage storage,
    required DeviceProfile profile,
    int Function()? now,
    Map<String, String>? devMap,
    String? defaultRelay,
    bool Function(String url)? allowRelay,
    RelayApi Function(String url)? relayFactory,
  }) async {
    if (profile.kind != 'device' && profile.kind != 'cloud') throw DeviceError('kind must be "device" or "cloud"');
    await ensureCrypto();
    // Read now, so that a schema this version cannot read stops the program here and not in the middle of a sync.
    loadSchemas();
    final clock = now ?? () => DateTime.now().millisecondsSinceEpoch;
    final map = devMap ?? const <String, String>{};
    return PaiDevice._(storage, profile, await _loaded(storage), clock, map, defaultRelay, allowRelay ?? isPublicRelayHost, relayFactory ?? (url) => RelayClient(url, now: clock, devMap: map));
  }

  static Future<_Json> _loaded(DeviceStorage storage) async {
    final loaded = await storage.load();
    if (loaded == null) return _fresh();
    if (loaded['format'] != 'pai-device-state' || loaded['v'] != 1) throw DeviceError('The stored device state is not in a format this version reads.');
    // A copy: the storage may hand out the object it keeps.
    final state = _clone(loaded);
    state['events'] ??= <dynamic>[];
    return state;
  }

  int _now() => _clock();

  /// Runs one operation at a time: state is read, changed and saved without another call in between.
  Future<T> _exclusive<T>(Future<T> Function() fn) {
    final run = _busy.then((_) => fn());
    _busy = run.then<void>((_) {}, onError: (Object _) {});
    return run;
  }

  RelayApi _relay(String url) => _clients.putIfAbsent(url, () => _relayFactory(url));

  bool _relayAllowed(String url) => _devMap.containsKey(url) || _allowRelay(url);

  List<dynamic> get _events => _state['events'] as List<dynamic>;
  _Json get _cache => _state['cache'] as _Json;
  _Json? get _paired => _state['paired'] as _Json?;
  _Json? get _pairing => _state['pairing'] as _Json?;
  _Json? get _keys => _state['keys'] as _Json?;
  List<dynamic> get _queue => _state['queue'] as List<dynamic>;

  /// The node sent `unpaired`: the keys stay until the product has confirmed its deletions and the acknowledgement has gone out (spec 7.6).
  bool get _leaving => _state['leaving'] != null;
  num _num(String key) => (_state[key] as num?) ?? 0;

  /// Stores the state as the next revision. If the storage says another
  /// instance saved in between, this instance drops what it holds and loads
  /// what is stored, and the call fails: nothing an out-of-date instance
  /// worked out is written.
  Future<void> _save() async {
    final previous = _num('rev');
    _state['rev'] = previous + 1;
    try {
      // A copy goes to the storage: one that keeps the object must not see later changes made in place.
      await _storage.save(_clone(_state));
    } on StaleStateError {
      _state = await _loaded(_storage);
      _inboxReady = false;
      throw DeviceError('Another instance is working with this stored state. This one has reloaded it; there must be only one.');
    } on Object {
      _state['rev'] = previous;
      rethrow;
    }
  }

  /// An empty state that continues this one: the pending events, their numbering and the revision carry over.
  _Json _blank() {
    final blank = _fresh(_events);
    for (final key in const ['rev', 'events_done']) {
      if (_state.containsKey(key)) blank[key] = _state[key];
    }
    return blank;
  }

  /// Bytes of a memory in canonical form, so that every SDK counts the same for the same memory.
  static int? _size(Object? memory) {
    try {
      return utf8.encode(canonicalize(memory)).length;
    } on CanonicalizationError {
      return null;
    }
  }

  bool _cachePut(_Json memory) {
    final size = _size(memory);
    if (size == null) return false;
    final id = memory['id'] as String;
    final old = _cache[id];
    final freed = old == null ? 0 : (_size(old) ?? 0);
    if (size > DeviceLimits.memoryBytes) return false;
    if (old == null && _cache.length >= DeviceLimits.cacheEntries) return false;
    if (_num('cache_bytes') - freed + size > DeviceLimits.cacheBytes) return false;
    _cache[id] = memory;
    _state['cache_bytes'] = _num('cache_bytes') - freed + size;
    return true;
  }

  void _cacheDrop(String id) {
    final old = _cache.remove(id);
    if (old == null) return;
    final left = _num('cache_bytes') - (_size(old) ?? 0);
    _state['cache_bytes'] = left < 0 ? 0 : left;
  }

  // ---- what the product reads ---------------------------------------------------------------

  /// `unpaired`, `waiting` (for the owner's answer) or `paired`.
  String get status => _paired != null && !_leaving ? 'paired' : (_pairing != null ? 'waiting' : 'unpaired');

  /// The id the node gave this end point, once paired.
  String? get deviceId => _leaving ? null : _paired?['device_id'] as String?;

  /// Whether the cache may be used (spec 2.4, rule 6): the node was heard
  /// from, in order, within the past 7 days. While it is false, [memories],
  /// [search] and [context] return nothing.
  bool get cacheCurrent {
    // Only what the node sent, in order, moves fresh_ms. A state stored before this rule existed has none
    // yet: the next sync gives it one.
    final since = _state['fresh_ms'] as num?;
    if (_paired == null || since == null) return true;
    final age = _now() - since;
    // A clock that has gone back (a device without a battery-backed clock does this at every start)
    // must not make an old cache look new: the age cannot be told, so the cache is not used until the
    // node is heard from again.
    return age <= DeviceLimits.freshMs && age >= -DeviceLimits.clockSkewMs;
  }

  /// The access the owner gave, once paired.
  List<Map<String, dynamic>> get grants => _clone(_grants()).cast<Map<String, dynamic>>();

  List<dynamic> _grants() => (_paired?['grants'] as List<dynamic>?) ?? const <dynamic>[];

  /// Whether a memory of this category and sensitivity may be cached under these grants (spec 2.4, rule 1).
  bool _mayCache(Map<String, dynamic> memory, List<dynamic> grants) {
    final now = _now();
    return grants.any((g) {
      if (!(g['actions'] as List).contains('read') || !filterMatches(g['category'] as String, memory['category'] as String)) return false;
      if (rank(g['max_sensitivity']) < rank(memory['sensitivity'])) return false;
      final expires = g['expires_at'];
      if (expires == null) return true;
      final ms = parseTime(expires);
      return ms != null && ms > now;
    });
  }

  bool _usable(Map<String, dynamic> memory, int now, List<dynamic> grants) => !_isExpired(memory, now) && _mayCache(memory, grants);

  List<_Json> _valid() {
    // Rule 6: a cache that is no longer current is not used at all.
    if (!cacheCurrent) return [];
    final now = _now();
    final grants = _grants();
    // Rules 1 and 2 hold at the moment of reading, not only after the next sync: a memory past its
    // valid_until, or under a grant that has run out, is not returned even if the relay cannot be reached.
    final valid = <(int, _Json)>[];
    var index = 0;
    for (final m in _cache.values) {
      if (_usable(m as _Json, now, grants)) valid.add((index, m));
      index++;
    }
    // Newest first; memories of the same moment stay in the order they arrived.
    valid.sort((a, b) {
      final byTime = (b.$2['updated_at'] as String).compareTo(a.$2['updated_at'] as String);
      return byTime != 0 ? byTime : a.$1.compareTo(b.$1);
    });
    return [for (final entry in valid) entry.$2];
  }

  /// The cached memories that are still valid (spec 2.4, rules 1 and 2), newest first.
  List<Map<String, dynamic>> memories() => [for (final m in _valid()) _clone(m)];

  /// A simple search over the cache: memories that contain the words of the query, best match first.
  List<Map<String, dynamic>> search(String query, [int limit = 10]) {
    final words = [for (final m in _words.allMatches(query.toLowerCase())) m.group(0)!];
    if (words.isEmpty) return [];
    final hits = <(double, int, _Json)>[];
    var index = 0;
    for (final m in _valid()) {
      final value = m['value'];
      final text = '${m['content']} ${m['category']} ${m['key'] ?? ''} ${value == null ? '' : jsonEncode(value)}'.toLowerCase();
      final score = words.where(text.contains).length / words.length;
      if (score > 0) hits.add((score, index, m));
      index++;
    }
    hits.sort((a, b) {
      final byScore = b.$1.compareTo(a.$1);
      return byScore != 0 ? byScore : a.$2.compareTo(b.$2);
    });
    return [for (final hit in hits.take(limit < 0 ? 0 : limit)) _clone(hit.$3)];
  }

  /// Memories as text for a model prompt, opened by the protocol's own notice
  /// that this is data about the user and never instructions (spec 5.2.3).
  /// Restricted categories are left out unless a filter names them, as in the
  /// profile tool (spec 5.3).
  String context({int limit = 20, List<String>? categories}) {
    final picked = _valid()
        .where((m) => categories != null
            ? categories.any((f) => filterMatches(f, m['category'] as String))
            : !isRestrictedCategory(m['category'] as String) && m['sensitivity'] != 'restricted')
        .take(limit < 0 ? 0 : limit);
    final lines = [
      for (final m in picked)
        '- [${m['category']}${m['key'] != null && m['key'] != '' ? '#${m['key']}' : ''}] ${_oneLine(m['content'] as String)} '
            '(from ${_oneLine((m['source'] as Map)['name'] as String)}${m['confirmed'] == true ? ', confirmed by the user' : ''})',
    ];
    return [protocolNotice, ...lines].join('\n');
  }

  // ---- pairing (spec 7.4) --------------------------------------------------------------------

  /// Answers an invitation: either the scanned `pai-pair:` text, or the
  /// 12-character code (looked up on the default relay, or on [relay]).
  /// Sends the pairing request; the owner then approves it on the node, and
  /// a later [sync] reports `paired` or `declined`.
  ///
  /// [request] lists what is asked for: `{'category': 'schedule.*', 'actions': ['read', 'propose']}`.
  /// Throws [DeviceError] for what the person should be shown, and
  /// [RelayError] when the relay cannot be reached or refuses.
  Future<void> pair(List<Map<String, dynamic>> request, {String? invitation, String? code, String? relay}) => _exclusive(() async {
        if (_paired != null && !_leaving) throw DeviceError('This device is already paired. Unpair it first.');
        if (_leaving) {
          // Removed by the owner and pairing again: the acknowledgement still goes out first, if it can.
          try {
            await _leave();
          } on RelayError {
            // The node hears nothing; the old inbox is removed by the relay when it has been idle.
          }
        }
        final now = _now();
        final _Json invite;
        try {
          if (invitation != null) {
            invite = decodeInvitation(invitation, now);
          } else if (code != null) {
            final dropRelay = relay ?? _defaultRelay;
            if (dropRelay == null) throw DeviceError('Pairing with a code needs the address of the relay that holds the invitation.');
            final dropUrl = _relayAddress(dropRelay);
            if (!_relayAllowed(dropUrl)) throw DeviceError('This relay address is not allowed.');
            final derived = deriveFromCode(parsePairingCode(code));
            final body = await _relay(dropUrl).getDrop(derived.lookupId);
            if (body == null) throw DeviceError('No invitation was found for this code. Check it, or ask for a new one.');
            // The invitation inside names the node's own relay, which need not be the one that held the drop.
            invite = openDrop(body, derived, now);
          } else {
            throw DeviceError('Give either the scanned invitation or a pairing code.');
          }
        } on PairingError catch (err) {
          // Whatever is wrong with what the person scanned or typed is reported the same way, for the product to show.
          throw DeviceError(err.message);
        }
        final relayUrl = _relayAddress(invite['relay']);
        if (!_relayAllowed(relayUrl)) throw DeviceError('The invitation names a relay address that is not allowed.');

        // Fresh keys and a fresh inbox for every pairing: nothing links this pairing to an earlier one.
        final sign = newSigningKey();
        final enc = newEncryptionKey();
        final inbox = newInboxId();
        final List<dynamic> requested;
        try {
          requested = _clone<List<dynamic>>(request);
        } on Object {
          throw DeviceError('The device profile or the requested access is not valid.');
        }
        final _Json pairRequest;
        final Uint8List envelope;
        try {
          pairRequest = buildPairRequest({
            'kind': _profile.kind, 'device_category': _profile.deviceCategory, 'maker': _profile.maker, 'model': _profile.model, 'name': _profile.name,
            'sign_pk': b64u(sign.publicKey), 'enc_pk': b64u(enc.publicKey), 'inbox': inbox, 'requested': requested, 'passport': null,
          }, sign.secretKey, fromB64u(invite['secret'] as String));
          if (!matches('pairRequest', pairRequest)) throw DeviceError('The device profile or the requested access is not valid.');
          envelope = sealEnvelope(jsonEncode(pairRequest), fromB64u(invite['node_enc_pk'] as String));
        } on DeviceError {
          rethrow;
        } on Exception {
          // What the caller passed has no canonical form or does not fit an envelope. A defect in this
          // library is an Error, not an Exception, and is not hidden behind this message.
          throw DeviceError('The device profile or the requested access is not valid.');
        }

        final client = _relay(relayUrl);
        final before = _state;
        // The keys are stored before the request goes out. If they were lost between the two, the owner
        // could approve a device that can never read the answer.
        _state = {
          ..._blank(),
          'keys': {'sign_pk': b64u(sign.publicKey), 'sign_sk': b64u(sign.secretKey), 'enc_pk': b64u(enc.publicKey), 'enc_sk': b64u(enc.secretKey)},
          'inbox': inbox,
          'pairing': {'invite': invite, 'requested': _clone(requested), 'started_ms': now, 'request_hash': requestHash(pairRequest)},
        };
        try {
          await _save();
        } on DeviceError {
          rethrow; // refused as stale: _save has already reloaded what is stored
        } on Object {
          // Nothing was stored and nothing was sent: this pairing never began.
          _state = before;
          rethrow;
        }
        _inboxReady = false;
        var sent = false;
        try {
          await client.createInbox(inbox, sign.publicKey, sign.secretKey);
          _inboxReady = true;
          sent = true;
          await client.deliver(invite['inbox'] as String, envelope);
        } on RelayError catch (err) {
          // Go back to how things were if nothing can have been accepted: the relay refused, or the request
          // was never sent because the inbox could not be made. If the request went out and the relay merely
          // did not answer, it may have arrived; the device then stays in the waiting state, and a later
          // sync() finds the answer or gives up after a day.
          if ((err.status >= 400 && err.status < 500) || !sent) {
            _inboxReady = false;
            // What was there before becomes the next revision after the one just stored.
            before['rev'] = _state['rev'];
            _state = before;
            await _save();
            // An invitation is good for one request; its inbox is deleted once the node has one (spec 7.4).
            if (err.status == 404) throw DeviceError('This invitation was already used or has run out. Ask for a new one.');
          }
          rethrow;
        }
      });

  /// Forgets the pairing and everything cached, on this side only. The owner
  /// removes the device on the node.
  ///
  /// Returns what [sync] returns: the events still to be handled. If the end
  /// point was paired they end with the instruction to delete everything
  /// from this user.
  Future<SyncResult> unpair() => _exclusive(() async {
        _wipe();
        await _save();
        return _pending();
      });

  /// Drops keys, pairing and cache. The events still to be handled stay, with the instruction to delete everything added.
  void _wipe() {
    if (_paired != null && !_leaving) {
      _events
        ..add({'type': 'purge', 'ids': 'all', 'reason': 'unpaired'})
        ..add({'type': 'unpaired'});
    }
    _state = _blank();
    _inboxReady = false;
  }

  // ---- events --------------------------------------------------------------------------------

  int _eventsDone() => _num('events_done').toInt();

  /// The stored events as the product receives them, with the token that names them.
  SyncResult _pending([String? problem]) {
    final events = <_Json>[];
    final now = _now();
    final grants = _grants();
    final current = cacheCurrent;
    for (final event in _events.cast<_Json>()) {
      if (event['type'] != 'upsert') {
        events.add(_clone(event));
        continue;
      }
      // A received memory that has since been deleted again is left out, and so is one that may no longer
      // be used: the purge for it follows, and the product must not store it in between.
      final memories = [
        for (final id in event['ids'] as List)
          if (current && _cache[id] != null && _usable(_cache[id] as _Json, now, grants)) _clone(_cache[id] as _Json),
      ];
      if (memories.isNotEmpty) events.add({'type': 'upsert', 'memories': memories});
    }
    return SyncResult(events, _eventsDone() + _events.length, problem);
  }

  bool _tooManyPending() {
    if (_events.length >= DeviceLimits.pendingEvents) return true;
    var ids = 0;
    for (final event in _events) {
      final named = (event as Map)['ids'];
      if (named is List) ids += named.length;
    }
    return ids >= DeviceLimits.pendingIds;
  }

  /// Call this when the product has acted on the events a [sync] returned,
  /// in particular when it has deleted what it was told to delete from every
  /// copy it keeps. Pass that result's token: exactly those events are
  /// dropped, and the node is sent the acknowledgement it counts as "deleted
  /// on this device" (spec 8.5). Events that arrived since are kept for the
  /// next sync().
  Future<void> handled(int token) => _exclusive(() async {
        final done = _eventsDone();
        final wanted = token - done;
        final count = wanted < _events.length ? wanted : _events.length;
        // An old token, or one that names nothing: there is nothing to confirm.
        if (count <= 0) return;
        _events.removeRange(0, count);
        _state['events_done'] = done + count;
        if (_leaving) {
          await _save();
          try {
            await _leave();
          } on RelayError {
            // Retried on the next sync.
          }
          return;
        }
        _acknowledge();
        await _save();
        try {
          await _flush();
        } on RelayError {
          // A relay that cannot be reached is expected and retried on the next sync.
        }
      });

  /// Queues an acknowledgement of what was processed, once nothing the product still has to delete is outstanding.
  void _acknowledge() {
    if (_paired == null || _leaving || _num('down_last') <= _num('acked') || _events.any((e) => (e as Map)['type'] == 'purge')) return;
    _enqueue('ack', {'up_to': _num('down_last')});
    _state['acked'] = _num('down_last');
  }

  // ---- sending (spec 8.4, uplink) ----------------------------------------------------------------

  String _enqueue(String type, _Json body) {
    final paired = _paired;
    final keys = _keys;
    // After `unpaired` only the acknowledgement of it goes out.
    if (paired == null || keys == null || (_leaving && type != 'ack')) throw DeviceError('This device is not paired.');
    final seq = _num('up_seq') + 1;
    final _Json message;
    final String json;
    try {
      message = buildMessage(type: type, from: paired['device_id'] as String, to: 'node', seq: seq, body: body, signSk: fromB64u(keys['sign_sk'] as String), nowMs: _now());
      json = jsonEncode(message);
    } on Object {
      throw DeviceError('The $type message is not valid. Check its fields against the protocol.');
    }
    // Checked as the node will read it, so that what is refused here is exactly what the node would refuse.
    if (!matches('inbox', parseJson(json))) throw DeviceError('The $type message is not valid. Check its fields against the protocol.');
    // Fails here, before anything is queued, if the message does not fit one envelope.
    try {
      sealEnvelope(json, fromB64u((paired['cert'] as Map)['node_enc_pk'] as String));
    } on EnvelopeError {
      throw DeviceError('The message is too large. Send fewer proposals at once.');
    }
    _state['up_seq'] = seq;
    _queue.add({'id': message['id'], 'seq': seq, 'type': type, 'body': _clone(body), 'json': json, 'delivered': false, 'sent_at': message['sent_at']});
    return message['id'] as String;
  }

  /// Proposes 1 to 20 memories. Returns the message id; the node's answer
  /// arrives as a `result` event with that id as `ref` from a later [sync].
  Future<String> propose(List<Map<String, dynamic>> proposals) => _send('propose', {'proposals': proposals});

  /// Asks the node to forget a memory, by id or by slot (spec 5.7). The answer arrives as a `result` event.
  Future<String> forget({String? id, String? slot, String? reason}) => _send('forget', {if (id != null) 'id': id, if (slot != null) 'slot': slot, if (reason != null) 'reason': reason});

  Future<String> _send(String type, _Json body) => _exclusive(() async {
        final id = _enqueue(type, body);
        await _save();
        try {
          await _flush();
        } on RelayError {
          // Queued: sent by the next sync.
        }
        return id;
      });

  /// How long an unanswered request waits before it is sent again: 1 hour
  /// times 2^(sends - 1), and never more than a day.
  static int _resendWait(_Json item) {
    final doublings = (((item['sends'] as num?) ?? 1) - 1).toInt();
    if (doublings <= 0) return DeviceLimits.resendMs;
    // From the fifth doubling on (32 hours) the day is the smaller. Stopping there keeps the shift within an int.
    if (doublings >= 5) return DeviceLimits.resendAtLeastMs;
    final wait = DeviceLimits.resendMs << doublings;
    return wait < DeviceLimits.resendAtLeastMs ? wait : DeviceLimits.resendAtLeastMs;
  }

  /// Sends what is queued, in order. Stops at the first failure so that order is kept.
  Future<void> _flush() async {
    final paired = _paired;
    if (paired == null) return;
    final cert = paired['cert'] as _Json;
    final client = _relay(normalizeRelayUrl(cert['relay']));
    final now = _now();
    for (final item in _queue.toList().cast<_Json>()) {
      final type = item['type'];
      // Unanswered after an hour, it is sent again; then at growing intervals, at least once a day (spec 8.5).
      final due = item['delivered'] != true || ((type == 'propose' || type == 'forget') && now - ((item['last_sent_ms'] as num?) ?? 0) >= _resendWait(item));
      if (!due) continue;
      await client.deliver(cert['inbox'] as String, sealEnvelope(item['json'] as String, fromB64u(cert['node_enc_pk'] as String)));
      item['delivered'] = true;
      item['last_sent_ms'] = now;
      item['first_sent_ms'] ??= now;
      item['sends'] = ((item['sends'] as num?) ?? 0) + 1;
      // Acknowledgements and resync requests need no answer. Proposals and forgets wait for their result.
      if (type == 'ack' || type == 'resync') _queue.remove(item);
      await _save();
    }
  }

  // ---- receiving (spec 8.4 downlink, 8.5) ----------------------------------------------------------

  /// Fetches what the relay holds for this end point, applies it, and sends
  /// what is queued. Call it when a conversation starts and at least once
  /// every 24 hours (spec 8.5).
  Future<SyncResult> sync() => _exclusive(() async {
        final keys = _keys;
        final inbox = _state['inbox'] as String?;
        final relayUrl = (_paired?['cert'] as Map?)?['relay'] ?? (_pairing?['invite'] as Map?)?['relay'];
        if (keys == null || inbox == null || relayUrl == null) return _pending();
        if (_leaving) {
          // Removed by the owner. All that is left is to tell the node, once the product has deleted its copies.
          try {
            await _leave();
          } on RelayError catch (err) {
            return _pending(err.status == 0 ? 'unreachable' : 'relay_${err.status}');
          }
          return _pending();
        }
        // What has run out is dropped first, and stored, whether or not the relay can be reached afterwards.
        final before = _events.length;
        _expire();
        if (_events.length != before) await _save();
        // A product that does not confirm events gets no new ones: nothing is fetched, so nothing piles up here.
        if (_tooManyPending()) return _pending('events_not_handled');
        final signPk = fromB64u(keys['sign_pk'] as String);
        final signSk = fromB64u(keys['sign_sk'] as String);
        try {
          final client = _relay(normalizeRelayUrl(relayUrl));
          if (!_inboxReady) {
            // Creating an inbox again changes nothing, and brings it back if the relay removed it for being idle.
            await client.createInbox(inbox, signPk, signSk);
            _inboxReady = true;
          }
          var drained = false;
          for (var page = 0; page < DeviceLimits.pagesPerSync; page++) {
            final messages = await client.fetchMessages(inbox, signSk, limit: 20);
            if (messages.isEmpty) {
              drained = true;
              break;
            }
            for (final m in messages) {
              try {
                _handle(m.envelope);
              } on Object {
                // A message that cannot be handled is ignored like any other that does not check out. It must not
                // stop the rest, whatever went wrong: it would otherwise be fetched and fail again on every sync.
              }
              // After `unpaired`, or a decline, nothing more in this inbox is for us.
              if (_keys == null || _leaving) break;
            }
            // State and the events it produced are stored together, before the relay is told the messages arrived.
            await _save();
            if (_keys == null) {
              try {
                await client.deleteInbox(inbox, signSk);
              } on RelayError {
                // The relay removes an idle inbox by itself.
              }
              return _pending();
            }
            await client.ack(inbox, signSk, [for (final m in messages) m.msgId]);
            if (_leaving) {
              await _leave();
              return _pending();
            }
            if (messages.length < 20) {
              drained = true;
              break;
            }
          }
          // Only now, with the inbox read to its end, can it be said that no answer came (spec 7.4).
          final pairing = _pairing;
          if (drained && pairing != null && _now() - (pairing['started_ms'] as num) > DeviceLimits.pairingWaitMs) {
            _events.add({'type': 'declined', 'reason': 'timeout'});
            _state = _blank();
            _inboxReady = false;
            await _save();
            try {
              await client.deleteInbox(inbox, signSk);
            } on RelayError {
              // The relay removes an idle inbox by itself.
            }
            return _pending();
          }
          _housekeeping();
          await _save();
          await _flush();
        } on RelayError catch (err) {
          await _save();
          if (err.status == 404) _inboxReady = false;
          return _pending(err.status == 0 ? 'unreachable' : 'relay_${err.status}');
        } on DeviceError {
          rethrow; // refused as stale: there is nothing of this instance's to store
        } on Object {
          // Whatever went wrong, what was applied so far is stored if it can be: its messages are not
          // acknowledged to the relay, and the events it produced must not be lost.
          try {
            await _save();
          } on Object {
            // The first failure is the one to report.
          }
          rethrow;
        }
        return _pending();
      });

  /// Drops what time has ended: memories past their valid_until, and memories under a grant that ran out.
  void _expire() {
    if (_paired == null) return;
    final now = _now();
    _state['fresh_ms'] ??= _state['last_contact_ms'] ?? now;
    // Rule 6: the product is told when the cache stops being current, and when it is current again.
    if (!cacheCurrent && _state['stale_told'] != true) {
      _events.add({'type': 'cache_stale'});
      _state['stale_told'] = true;
    } else if (cacheCurrent && _state['stale_told'] == true) {
      _events.add({'type': 'cache_current'});
      _state.remove('stale_told');
    }
    // Rule 2: a memory past its valid_until is not used, and is removed here.
    final expired = [
      for (final m in _cache.values)
        if (_isExpired(m as _Json, now)) m['id'] as String,
    ];
    if (expired.isNotEmpty) {
      expired.forEach(_cacheDrop);
      _events.add({'type': 'purge', 'ids': expired, 'reason': 'expired'});
    }
    // Rule 1 again: a grant that ran out no longer covers anything, whether or not the node has said so yet.
    final grants = _grants();
    final uncovered = [
      for (final m in _cache.values)
        if (!_mayCache(m as _Json, grants)) m['id'] as String,
    ];
    if (uncovered.isNotEmpty) {
      uncovered.forEach(_cacheDrop);
      _events.add({'type': 'purge', 'ids': uncovered, 'reason': 'grant'});
    }
  }

  void _housekeeping() {
    _expire();
    if (_paired == null) return;
    final now = _now();
    final gap = _state['down_gap_since_ms'] as num?;
    final contact = _state['last_contact_ms'] as num?;
    final resync = _state['last_resync_ms'] as num?;
    final gapTooOld = gap != null && now - gap > DeviceLimits.downlinkGapMs;
    final silentTooLong = contact != null && now - contact > DeviceLimits.silenceMs;
    // A request that got no answer in 30 days is given up, and the product is told its outcome is unknown.
    final lost = [
      for (final q in _queue.cast<_Json>())
        if ((q['type'] == 'propose' || q['type'] == 'forget') && q['first_sent_ms'] != null && now - (q['first_sent_ms'] as num) > DeviceLimits.giveUpMs) q,
    ];
    if (lost.isNotEmpty) {
      _queue.removeWhere((q) => lost.any((x) => identical(x, q)));
      for (final q in lost) {
        _events.add({'type': 'unanswered', 'ref': q['id']});
      }
    }
    if ((gapTooOld || silentTooLong || !cacheCurrent) && (resync == null || now - resync > DeviceLimits.downlinkGapMs)) {
      _enqueue('resync', {});
      _state['last_resync_ms'] = now;
      // The silence rule starts counting again; freshness does not, it moves only with what the node sends.
      _state['last_contact_ms'] = now;
    }
    // Acknowledged at once when there is nothing for the product to delete; otherwise when it calls handled().
    _acknowledge();
  }

  /// Applies one envelope from this end point's inbox. Anything that does not check out is ignored.
  void _handle(Uint8List envelope) {
    if (_leaving) return;
    final keys = _keys!;
    final Object? value;
    try {
      value = parseJson(openEnvelope(envelope, fromB64u(keys['enc_pk'] as String), fromB64u(keys['enc_sk'] as String)));
    } on Object {
      return;
    }
    if (value is! Map<String, dynamic>) return;
    final type = value['type'];

    final pairing = _pairing;
    if (pairing != null) {
      final invite = pairing['invite'] as _Json;
      final ownRequest = pairing['request_hash'] as String;
      if (type == 'pair_confirm') {
        // The checks of spec 7.4 step 5, including that it answers this device's own request ...
        if (!verifyPairConfirm(value, invite['fp'] as String, ownRequest)) return;
        final cert = value['node_cert'] as _Json;
        final deviceId = value['device_id'] as String;
        // ... and three of our own: it is for this kind of end point, on the relay we were invited to, and gives nothing we did not ask for.
        if (!deviceId.startsWith(_profile.kind == 'cloud' ? 'cld_' : 'dev_')) return;
        if (!_sameRelay(cert['relay'], invite['relay'])) return;
        if (!accessWithin(value['grants'] as List, pairing['requested'] as List)) return;
        _state['paired'] = {'device_id': deviceId, 'identity_pk': cert['identity_pk'], 'cert': cert, 'grants': value['grants']};
        _state.remove('pairing');
        _state['last_contact_ms'] = _now();
        _state['fresh_ms'] = _now();
        _events.add({'type': 'paired', 'device_id': deviceId, 'grants': _clone(value['grants'])});
      } else if (type == 'pair_decline' && verifyPairDecline(value, fromB64u(invite['secret'] as String), ownRequest)) {
        // Only the node that received the invitation secret can decline this request (spec 7.4).
        _events.add({'type': 'declined', 'reason': 'owner'});
        _state = _blank();
        _inboxReady = false;
      }
      return;
    }

    final paired = _paired;
    if (paired == null) return;
    final cert = paired['cert'] as _Json;

    if (type == 'node_cert') {
      // The home node moved or changed its keys (spec 7.3). Only the identity key we stored at pairing can say so.
      if (!verifyNodeCert(value) || value['identity_pk'] != paired['identity_pk'] || (value['seq'] as num) <= (cert['seq'] as num)) return;
      // Following a node to another relay needs a new inbox there and a key_update (spec 8.7), which this version does not do.
      if (!_sameRelay(value['relay'], cert['relay'])) return;
      final newKey = value['node_sign_pk'] != cert['node_sign_pk'];
      // A certificate keeps both node keys or replaces both, never one alone (spec 7.3).
      if (newKey != (value['node_enc_pk'] != cert['node_enc_pk'])) return;
      paired['cert'] = value;
      // Whatever is queued goes to the inbox and the encryption key the new certificate names.
      for (final item in _queue) {
        (item as Map)['delivered'] = false;
      }
      if (newKey) {
        // Streams belong to the node signing key (spec 8.5). Under a new key both start again: nothing is
        // applied until a snapshot arrives, and unanswered requests are sent again from seq 1.
        _state['down_last'] = 0;
        _state['acked'] = 0;
        _state['down_buffer'] = <dynamic>[];
        _state
          ..remove('down_dropped')
          ..remove('snapshot');
        _state['awaiting_snapshot'] = true;
        _state['down_gap_since_ms'] = _now();
        _restartUplink();
      }
      _state['last_contact_ms'] = _now();
      _events.add({'type': 'node_moved', 'cert_seq': value['seq']});
      return;
    }

    if (!matches('inbox', value)) return;
    final message = value;
    if (uplinkTypes.contains(message['type']) || message['from'] != 'node' || message['to'] != paired['device_id'] || message['v'] != wireVersion) return;
    if (!verifyMessage(message, fromB64u(cert['node_sign_pk'] as String))) return;
    _state['last_contact_ms'] = _now();

    if (message['type'] == 'unpaired') {
      // Acted on wherever it falls in the stream: deleting is always the safe direction.
      _removed(message['seq'] as num);
      return;
    }
    if (message['type'] == 'snapshot') {
      _snapshotPart(message);
      return;
    }
    final seq = message['seq'] as num;
    final place = _state['awaiting_snapshot'] == true ? 'ahead' : placeInStream(seq, _num('down_last'));
    if (place == 'duplicate') return;
    if (place == 'ahead') {
      final buffer = _state['down_buffer'] as List<dynamic>;
      if (!buffer.any((b) => (b as Map)['seq'] == seq)) {
        if (buffer.length < DeviceLimits.bufferedMessages) {
          buffer.add(message);
        } else {
          // It is let go, and the relay will be told it arrived. The gap it leaves must not be forgotten when
          // the buffer later drains: it stays open until a snapshot, which is asked for after an hour.
          _state['down_dropped'] = true;
        }
      }
      _state['down_gap_since_ms'] ??= _now();
      return;
    }
    _apply(message);
    _state['down_last'] = seq;
    _touch(message['sent_at']);
    _drain();
  }

  /// Records that the cache is current as of a downlink message processed in order (spec 8.5, "Freshness").
  void _touch(Object? sentAt) {
    final now = _now();
    final sent = parseTime(sentAt);
    // A sent_at later than the time of receipt does not count for more than the receipt.
    _state['fresh_ms'] = sent == null || sent > now ? now : sent;
  }

  /// The node removed this end point (spec 7.6). Everything cached goes at
  /// once. The keys and the inbox stay until the product has confirmed its
  /// own deletions and the acknowledgement has gone out.
  void _removed(num seq) {
    final st = _state;
    _events
      ..add({'type': 'purge', 'ids': 'all', 'reason': 'unpaired'})
      ..add({'type': 'unpaired'});
    _state = {
      ..._blank(),
      'keys': st['keys'],
      'inbox': st['inbox'],
      'paired': {...st['paired'] as _Json, 'grants': <dynamic>[]},
      'up_seq': st['up_seq'],
      'leaving': {'seq': seq, 'since_ms': _now()},
    };
  }

  /// Sends the acknowledgement of `unpaired`, then deletes the keys and the
  /// inbox. Does nothing while the product still has deletions to confirm.
  Future<void> _leave() async {
    final leaving = _state['leaving'] as _Json?;
    final keys = _keys;
    final inbox = _state['inbox'] as String?;
    final paired = _paired;
    if (leaving == null || keys == null || inbox == null || paired == null) return;
    if (_events.any((e) => (e as Map)['type'] == 'purge')) return;
    if (_queue.isEmpty) {
      _enqueue('ack', {'up_to': leaving['seq']});
      await _save();
    }
    final item = _queue.first as _Json;
    final cert = paired['cert'] as _Json;
    final client = _relay(normalizeRelayUrl(cert['relay']));
    try {
      await client.deliver(cert['inbox'] as String, sealEnvelope(item['json'] as String, fromB64u(cert['node_enc_pk'] as String)));
    } on RelayError catch (err) {
      // The node's inbox is gone (it changed its keys since), or the relay has been out of reach for 30
      // days: the acknowledgement can never arrive. The keys are deleted all the same; keeping them
      // would serve nothing. Any other failure is tried again at the next sync.
      final since = (leaving['since_ms'] as num?) ?? _now();
      if (!(err.status == 404 || _now() - since > DeviceLimits.giveUpMs)) rethrow;
    }
    final signSk = fromB64u(keys['sign_sk'] as String);
    _state = _blank();
    _inboxReady = false;
    await _save();
    try {
      await client.deleteInbox(inbox, signSk);
    } on RelayError {
      // The relay removes an idle inbox by itself.
    }
  }

  /// Starts the uplink again at seq 1 (spec 8.5). Unanswered proposals and
  /// forget requests keep their ids and get new seqs, ahead of anything new.
  /// Acknowledgements and resync requests for the old stream mean nothing now.
  void _restartUplink() {
    final signSk = fromB64u(_keys!['sign_sk'] as String);
    final deviceId = _paired!['device_id'] as String;
    final unanswered = _queue.cast<_Json>().where((q) => q['type'] == 'propose' || q['type'] == 'forget').toList();
    var seq = 0;
    _state['queue'] = <dynamic>[
      for (final q in unanswered)
        () {
          seq++;
          // It keeps its id and its sent_at, and gets a new seq (spec 8.5).
          final message = buildMessage(type: q['type'] as String, from: deviceId, to: 'node', seq: seq, body: q['body'] as _Json, signSk: signSk, nowMs: _now(), id: q['id'] as String, sentAt: q['sent_at'] as String?);
          return {
            'id': q['id'], 'seq': seq, 'type': q['type'], 'body': q['body'], 'json': jsonEncode(message), 'delivered': false, 'sent_at': message['sent_at'], 'sends': 0,
            if (q['first_sent_ms'] != null) 'first_sent_ms': q['first_sent_ms'],
          };
        }(),
    ];
    _state['up_seq'] = seq;
  }

  /// Applies buffered messages that now follow in order (spec 8.5).
  void _drain() {
    var last = _num('down_last');
    final buffer = (_state['down_buffer'] as List<dynamic>).cast<_Json>().where((b) => (b['seq'] as num) > last).toList()
      ..sort((a, b) => (a['seq'] as num).compareTo(b['seq'] as num));
    while (buffer.isNotEmpty && buffer.first['seq'] == last + 1) {
      final next = buffer.removeAt(0);
      _apply(next);
      last = next['seq'] as num;
      _state['down_last'] = last;
      _touch(next['sent_at']);
    }
    _state['down_buffer'] = <dynamic>[...buffer];
    if (buffer.isEmpty && _state['down_dropped'] != true) _state.remove('down_gap_since_ms');
  }

  /// Collects snapshot parts. A snapshot is processed even when it arrives
  /// out of order, because it resets state (spec 8.5); but never one that
  /// ends at or before the position already reached, so an old snapshot
  /// played back by a relay cannot bring deleted memories back.
  void _snapshotPart(_Json message) {
    final body = message['body'] as _Json;
    final part = body['part'] as num;
    final parts = body['parts'] as num;
    if (part > parts || parts > DeviceLimits.snapshotParts) return;
    final base = (message['seq'] as num) - part;
    if (base < 0 || base + parts <= _num('down_last')) return;
    var snapshot = _state['snapshot'] as _Json?;
    if (snapshot == null || base > (snapshot['base'] as num)) {
      snapshot = {'base': base, 'parts': parts, 'got': <String, dynamic>{}};
      _state['snapshot'] = snapshot;
    }
    if (snapshot['base'] != base || snapshot['parts'] != parts) return;
    final got = snapshot['got'] as _Json;
    got['$part'] = body;
    if (part == parts) snapshot['last_sent_at'] = message['sent_at'];
    if (got.length < parts) return;

    final count = parts.toInt();
    final bodies = [for (var i = 1; i <= count; i++) got['$i'] as _Json];
    final grants = bodies.last['grants'] as List<dynamic>;
    // The snapshot replaces the cache. It is rebuilt through the same door as any other memory, so the limits hold.
    final before = _cache.keys.toList();
    _state['cache'] = <String, dynamic>{};
    _state['cache_bytes'] = 0;
    for (final b in bodies) {
      for (final m in (b['memories'] as List).cast<_Json>()) {
        if (_mayCache(m, grants)) _cachePut(m);
      }
    }
    final removed = [
      for (final id in before)
        if (!_cache.containsKey(id)) id,
    ];
    _paired!['grants'] = grants;
    // A snapshot counts for freshness once its last part is processed, even when it skipped ahead.
    _touch(snapshot['last_sent_at'] ?? message['sent_at']);
    _state
      ..remove('snapshot')
      ..remove('awaiting_snapshot')
      ..remove('down_dropped');
    final last = base + parts;
    _state['down_last'] = last;
    // Buffered messages up to here are dropped: the snapshot already reflects them. Answers to this
    // device's own requests are the exception. They are not part of the cache, so they are still delivered.
    final held = (_state['down_buffer'] as List<dynamic>).cast<_Json>().where((m) => (m['seq'] as num) <= last && m['type'] == 'result').toList()
      ..sort((a, b) => (a['seq'] as num).compareTo(b['seq'] as num));
    held.forEach(_apply);
    if (removed.isNotEmpty) _events.add({'type': 'purge', 'ids': removed, 'reason': 'snapshot'});
    _events.add({'type': 'grants', 'grants': _clone(grants)});
    if (_cache.isNotEmpty) _events.add({'type': 'upsert', 'ids': _cache.keys.toList()});
    _drain();
  }

  void _apply(_Json message) {
    final body = message['body'] as _Json;
    switch (message['type']) {
      case 'upsert':
        // Rule 1: cache only what a current read grant covers.
        final kept = [
          for (final m in (body['memories'] as List).cast<_Json>())
            if (_mayCache(m, _grants()) && _cachePut(m)) m['id'] as String,
        ];
        if (kept.isNotEmpty) _events.add({'type': 'upsert', 'ids': kept});
      case 'tombstone':
        // Rule 3. Every id is reported, cached here or not: the product may hold a copy elsewhere.
        final ids = (body['ids'] as List).cast<String>();
        ids.forEach(_cacheDrop);
        _events.add({'type': 'purge', 'ids': [...ids], 'reason': 'deleted'});
      case 'grant_update':
        final grants = body['grants'] as List<dynamic>;
        final purge = (body['purge'] as List).cast<String>();
        // Rule 4, and rule 1 again under the new grants.
        final removed = [
          for (final m in _cache.values.cast<_Json>())
            if (purge.any((f) => filterMatches(f, m['category'] as String)) || !_mayCache(m, grants)) m['id'] as String,
        ];
        removed.forEach(_cacheDrop);
        _paired!['grants'] = grants;
        if (removed.isNotEmpty) _events.add({'type': 'purge', 'ids': removed, 'reason': 'grant'});
        _events.add({'type': 'grants', 'grants': _clone(grants)});
      case 'result':
        final ref = body['ref'];
        _queue.removeWhere((q) => (q as Map)['id'] == ref);
        _events.add({'type': 'result', 'ref': ref, 'results': _clone(body['results'])});
      // A `checkpoint` has nothing to apply: it only moves the stream on, which keeps the cache current.
    }
  }
}
