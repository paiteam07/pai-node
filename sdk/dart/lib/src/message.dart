/// Stream messages (spec 8.4) and the ordering rule every receiver follows (spec 8.5).
library;

import 'dart:typed_data';

import 'base32.dart';
import 'crypto.dart';
import 'signed.dart';
import 'time.dart';

const String wireVersion = '0.1';
const List<String> uplinkTypes = ['propose', 'forget', 'ack', 'resync'];

/// `msg_` followed by a ULID: 48 bits of time and 80 random bits, in Crockford base32.
String newMessageId(int nowMs) {
  final out = List<String>.filled(26, '0');
  var t = nowMs;
  for (var i = 9; i >= 0; i--) {
    out[i] = crockford[t % 32];
    t ~/= 32;
  }
  // 16 characters of 5 random bits each. 256 is a multiple of 32, so masking a random byte keeps the distribution uniform.
  final random = randomBytes(16);
  for (var i = 0; i < 16; i++) {
    out[10 + i] = crockford[random[i] & 31];
  }
  return 'msg_${out.join()}';
}

Json buildMessage({required String type, required String from, required String to, required num seq, required Map<String, dynamic> body, required Uint8List signSk, required int nowMs, String? id, String? sentAt}) {
  final unsigned = <String, dynamic>{'type': type, 'v': wireVersion, 'from': from, 'to': to, 'id': id ?? newMessageId(nowMs), 'seq': seq, 'sent_at': sentAt ?? timestamp(nowMs), 'body': body};
  return signObject(unsigned, signSk);
}

bool verifyMessage(Map<String, dynamic> message, Uint8List senderSignPk) => verifyObject(message, senderSignPk);

/// Where a message stands against a stream's position (spec 8.5): `last` is
/// the highest seq processed in order.
String placeInStream(num seq, num last) {
  if (seq <= last) return 'duplicate';
  return seq == last + 1 ? 'next' : 'ahead';
}
