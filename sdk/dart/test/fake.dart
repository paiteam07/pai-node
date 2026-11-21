// A relay in memory and a node small enough to read, for testing the device
// without a network.
//
// The node here does only what a test needs: it signs with real keys and
// builds real protocol objects, so that everything the device checks is
// exercised. A port of sdk/python/tests/fake.py.
import 'dart:convert';
import 'dart:typed_data';

import 'package:pai_device/src/base32.dart';
import 'package:pai_device/src/crypto.dart';
import 'package:pai_device/src/envelope.dart';
import 'package:pai_device/src/message.dart';
import 'package:pai_device/src/pairing.dart';
import 'package:pai_device/src/relay.dart';
import 'package:pai_device/src/signed.dart';
import 'package:pai_device/src/time.dart';

const String relayUrl = 'https://relay.pai.test';

/// Stores envelopes per inbox. [down] makes every call fail as an unreachable relay would.
///
/// The `...Now` methods do the work at once, for the node side of a test,
/// which has no reason to wait. The [RelayApi] methods are the same calls as
/// the device makes them.
class FakeRelay implements RelayApi {
  final Map<String, List<RelayMessage>> inboxes = {};
  int counter = 0;
  bool down = false;
  final Map<String, Uint8List> drops = {};

  /// Calls that fail although the relay is up: a name such as "deliver" mapped to an HTTP status (0: no answer).
  Map<String, int> failing = {};

  void _check([String? call]) {
    if (down) throw RelayError(0, 'The relay could not be reached.');
    final status = failing[call];
    if (status != null) throw RelayError(status, status == 0 ? 'The relay could not be reached.' : 'The relay answered $status.');
  }

  void createInboxNow(String inboxId) {
    _check('create_inbox');
    inboxes.putIfAbsent(inboxId, () => []);
  }

  String deliverNow(String inboxId, Uint8List envelope) {
    if (!inboxes.containsKey(inboxId) && !down) throw RelayError(404, 'The relay answered 404.');
    counter++;
    final lost = failing.containsKey('deliver_lost_answer');
    // The envelope arrives, and the answer to the sender does not.
    if (lost) inboxes[inboxId]!.add(RelayMessage('rm_$counter', envelope));
    _check('deliver');
    if (lost) throw RelayError(0, 'The relay could not be reached.');
    inboxes[inboxId]!.add(RelayMessage('rm_$counter', envelope));
    return 'rm_$counter';
  }

  @override
  Future<void> createInbox(String inboxId, Uint8List signPk, Uint8List signSk) async => createInboxNow(inboxId);

  @override
  Future<void> deleteInbox(String inboxId, Uint8List signSk) async {
    _check();
    inboxes.remove(inboxId);
  }

  @override
  Future<String> deliver(String inboxId, Uint8List envelope) async => deliverNow(inboxId, envelope);

  @override
  Future<List<RelayMessage>> fetchMessages(String inboxId, Uint8List signSk, {int limit = 20}) async {
    _check();
    final held = inboxes[inboxId];
    if (held == null) throw RelayError(404, 'The relay answered 404.');
    return held.take(limit).toList();
  }

  @override
  Future<void> ack(String inboxId, Uint8List signSk, List<String> msgIds) async {
    _check('ack');
    inboxes[inboxId] = [
      for (final m in inboxes[inboxId] ?? const <RelayMessage>[])
        if (!msgIds.contains(m.msgId)) m,
    ];
  }

  @override
  Future<Uint8List?> getDrop(String lookupId) async {
    _check();
    return drops.remove(lookupId);
  }
}

class FakeNode {
  FakeNode(this.relay, this.now) {
    final identity = newSigningKey();
    identityPk = identity.publicKey;
    identitySk = identity.secretKey;
    newKeys();
  }

  final FakeRelay relay;
  final int Function() now;
  late final Uint8List identityPk;
  late final Uint8List identitySk;
  late Uint8List signPk;
  late Uint8List signSk;
  late Uint8List encPk;
  late Uint8List encSk;
  late String inbox;
  late Map<String, dynamic> cert;
  late Uint8List secret;
  late String pairInbox;
  int certSeq = 0;
  int downSeq = 0;

  /// The request of the paired device.
  Map<String, dynamic>? device;
  String deviceId = 'dev_01JD8JZ4M2P6Q8R0S2T4V6W8X0';

  /// New node keys, a new inbox and the next certificate, as after a move.
  Map<String, dynamic> newKeys() {
    final sign = newSigningKey();
    final enc = newEncryptionKey();
    signPk = sign.publicKey;
    signSk = sign.secretKey;
    encPk = enc.publicKey;
    encSk = enc.secretKey;
    inbox = newInboxId();
    relay.createInboxNow(inbox);
    certSeq++;
    downSeq = 0;
    return cert = signObject({
      'type': 'node_cert', 'v': '0.1', 'user_id': 'usr_${fingerprintOf(identityPk)}', 'identity_pk': b64u(identityPk),
      'node_sign_pk': b64u(signPk), 'node_enc_pk': b64u(encPk), 'inbox': inbox, 'relay': relayUrl,
      'seq': certSeq, 'issued_at': timestamp(now()),
    }, identitySk);
  }

  String invite() {
    secret = blake2b(Uint8List.fromList([...utf8.encode('secret'), certSeq, ...utf8.encode(inbox)]));
    pairInbox = newInboxId();
    relay.createInboxNow(pairInbox);
    final invite = {
      'type': 'pair_invite', 'v': '0.1', 'relay': relayUrl, 'inbox': pairInbox, 'node_enc_pk': b64u(encPk),
      'fp': fingerprintOf(identityPk), 'secret': b64u(secret), 'exp': timestamp(now() + 600000),
    };
    return 'pai-pair:${b64u(utf8.encode(jsonEncode(invite)))}';
  }

  Map<String, dynamic> takeRequest() {
    final held = relay.inboxes[pairInbox]!;
    if (held.length != 1) throw StateError('Expected one pairing request, found ${held.length}');
    final request = jsonDecode(openEnvelope(held.single.envelope, encPk, encSk)) as Map<String, dynamic>;
    relay.inboxes.remove(pairInbox);
    return device = request;
  }

  void toDevice(Map<String, dynamic> object) {
    relay.deliverNow(device!['inbox'] as String, sealEnvelope(jsonEncode(object), fromB64u(device!['enc_pk'] as String)));
  }

  void confirm(List<Map<String, dynamic>> grants, [Map<String, dynamic> overrides = const {}]) {
    final confirm = <String, dynamic>{
      'type': 'pair_confirm', 'v': '0.1', 'device_id': deviceId, 'request': requestHash(device!), 'node_cert': cert,
      'grants': grants, 'issued_at': timestamp(now()), ...overrides,
    };
    toDevice(signObject(confirm, signSk));
  }

  Map<String, dynamic> message(String type, Map<String, dynamic> body, {int? seq, Uint8List? signSk, String? to}) {
    seq ??= ++downSeq;
    return buildMessage(type: type, from: 'node', to: to ?? deviceId, seq: seq, body: body, signSk: signSk ?? this.signSk, nowMs: now());
  }

  Map<String, dynamic> send(String type, Map<String, dynamic> body, {int? seq, Uint8List? signSk, String? to}) {
    final sent = message(type, body, seq: seq, signSk: signSk, to: to);
    toDevice(sent);
    return sent;
  }

  /// Uplink messages waiting in the node inbox, decrypted and removed.
  List<Map<String, dynamic>> received() {
    final out = [
      for (final m in relay.inboxes[inbox] ?? const <RelayMessage>[]) jsonDecode(openEnvelope(m.envelope, encPk, encSk)) as Map<String, dynamic>,
    ];
    relay.inboxes[inbox] = [];
    return out;
  }
}

Map<String, dynamic> memory(String id, String category, String content, {String sensitivity = 'low', Map<String, dynamic> extra = const {}}) => {
      'id': id, 'category': category, 'content': content, 'source': {'kind': 'user', 'name': 'User'}, 'sensitivity': sensitivity,
      'confirmed': true, 'observed_at': '2026-12-01T00:00:00.000Z', 'updated_at': '2026-12-01T00:00:00.000Z', ...extra,
    };
