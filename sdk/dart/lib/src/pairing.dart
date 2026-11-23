/// Pairing objects and their checks (spec 7.3, 7.4, 8.2), as a device needs them.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'base32.dart';
import 'crypto.dart';
import 'message.dart' show wireVersion;
import 'schema.dart';
import 'signed.dart';
import 'taxonomy.dart';
import 'time.dart';

const String invitePrefix = 'pai-pair:';
const int pairingCodeChars = 12;
const int dropMaxBytes = 4096;
const int _nonceBytes = 24;

/// Something is wrong with what the person scanned or typed. The message can be shown to them.
class PairingError implements Exception {
  PairingError(this.message);
  final String message;
  @override
  String toString() => message;
}

/// The identity fingerprint: the first 10 bytes of BLAKE2b-256 over the identity public key, as 16 characters (spec 7.1).
String fingerprintOf(Uint8List identityPk) => base32Encode(Uint8List.sublistView(blake2b(identityPk), 0, 10));

// ---- node certificate (spec 7.3) ----------------------------------------------------------

/// Checks that a node certificate is well formed, names the user its identity
/// key belongs to, and is signed by that identity key. This does not say the
/// identity is the right one: the caller compares the fingerprint or the key
/// with what it already trusts.
bool verifyNodeCert(Object? cert) {
  if (!matches('nodeCert', cert)) return false;
  final c = cert as Map<String, dynamic>;
  final identityPk = publicKeyFrom(c['identity_pk']);
  if (identityPk == null) return false;
  if (c['user_id'] != 'usr_${fingerprintOf(identityPk)}') return false;
  final nodeEncPk = publicKeyFrom(c['node_enc_pk']);
  if (nodeEncPk == null || !usableEncryptionKey(nodeEncPk) || publicKeyFrom(c['node_sign_pk']) == null) return false;
  return verifyObject(c, identityPk);
}

// ---- invitation -----------------------------------------------------------------------------

final RegExp _edges = RegExp(r'^[ \t\r\n]+|[ \t\r\n]+$');

/// Reads a scanned `pai-pair:` string. Throws [PairingError] if it is not a valid, unexpired invitation.
Map<String, dynamic> decodeInvitation(String text, int nowMs) {
  // Only plain spaces and line ends around a scanned or pasted code are ignored.
  final trimmed = text.replaceAll(_edges, '');
  if (!trimmed.startsWith(invitePrefix)) throw PairingError('This is not a PAI pairing code.');
  String json;
  try {
    json = utf8Strict(fromB64u(trimmed.substring(invitePrefix.length)));
  } on Object {
    throw PairingError('The pairing code is damaged.');
  }
  return _checkInvitation(json, nowMs);
}

Map<String, dynamic> _checkInvitation(String json, int nowMs) {
  Object? value;
  try {
    value = parseJson(json);
  } on WireFormatError {
    throw PairingError('The pairing code is damaged.');
  }
  if (!matches('pairInvite', value)) throw PairingError('The pairing code is damaged.');
  final invite = value as Map<String, dynamic>;
  if (invite['v'] != wireVersion) throw PairingError('This pairing code is for another version of the protocol.');
  final exp = parseTime(invite['exp']);
  if (exp == null || exp <= nowMs) throw PairingError('This pairing code has expired. Ask for a new one.');
  final nodeEncPk = publicKeyFrom(invite['node_enc_pk']);
  // The secret has the right length by the schema; it must also be the one encoding of 32 bytes.
  if (nodeEncPk == null || !usableEncryptionKey(nodeEncPk) || publicKeyFrom(invite['secret']) == null) throw PairingError('The pairing code is damaged.');
  return invite;
}

// ---- the 12-character pairing code and its drop (spec 7.4, 8.2) ---------------------------------

/// Reads a typed pairing code. Throws [PairingError] unless it is 12 allowed characters.
String parsePairingCode(String text) {
  String code;
  try {
    code = normalizeTyped(text);
  } on FormatException {
    throw PairingError('A pairing code has 12 letters and digits.');
  }
  if (code.length != pairingCodeChars) throw PairingError('A pairing code has 12 letters and digits.');
  return code;
}

/// The three values both sides derive from a pairing code (spec 8.2).
class CodeDerived {
  CodeDerived(this.lookupId, this.dropKey, this.secret);
  final String lookupId;
  final Uint8List dropKey;
  final Uint8List secret;
}

Uint8List _tagged(String tag, Uint8List root) => Uint8List.fromList([...utf8.encode(tag), ...root]);

final RegExp _codeRe = RegExp(r'^[0-9A-HJKMNP-TV-Z]{12}$');

/// Derives the drop's address, its key and the invitation secret from a
/// normalized code. The derivation is deliberately slow (Argon2id): the relay
/// holds the drop and its address, and with a fast hash it could try codes
/// offline or build a table for every code in advance.
CodeDerived deriveFromCode(String code) {
  if (!_codeRe.hasMatch(code)) throw PairingError('A pairing code has 12 letters and digits.');
  final root = argon2id(code, utf8Bytes('PAI-DROP-SALT-01'), 3, 2097152);
  final derived = CodeDerived(base32Encode(blake2b(_tagged('PAI-DROP-ID', root), 16)), blake2b(_tagged('PAI-DROP-KEY', root)), blake2b(_tagged('PAI-PAIR-SECRET', root)));
  root.fillRange(0, root.length, 0);
  return derived;
}

/// Opens a fetched drop and returns its invitation. The invitation's secret must be the one the code derives.
Map<String, dynamic> openDrop(Uint8List body, CodeDerived derived, int nowMs) {
  if (body.length <= _nonceBytes || body.length > dropMaxBytes) throw PairingError('No invitation was found for this code.');
  String json;
  try {
    final plain = aeadDecrypt(Uint8List.sublistView(body, _nonceBytes), utf8Bytes('pai-drop/0.1${derived.lookupId}'), Uint8List.sublistView(body, 0, _nonceBytes), derived.dropKey);
    json = utf8Strict(plain);
  } on Object {
    throw PairingError('No invitation was found for this code.');
  }
  final invite = _checkInvitation(json, nowMs);
  if (invite['secret'] != b64u(derived.secret)) throw PairingError('The invitation does not belong to this code.');
  return invite;
}

/// Whether everything in `granted` was asked for in `requested`: the owner
/// approves all, some or none of a request (spec 6.4), never more.
///
/// "More" is a category or an action that was not requested, or a ceiling
/// above the requested one (spec 7.4). An expiry or an auto-accept level
/// never counts.
bool accessWithin(List<dynamic> granted, List<dynamic> requested) => granted.every((g) => (g['actions'] as List).every((action) => requested.any((r) =>
    (r['actions'] as List).contains(action) &&
    filterCovers(r['category'] as String, g['category'] as String) &&
    rank(g['max_sensitivity'] ?? 'medium') <= rank(r['max_sensitivity'] ?? 'medium'))));

// ---- request, confirmation, decline (spec 7.4) ---------------------------------------------------

const List<String> _requestUnsigned = ['mac', 'sig'];

/// Builds a pairing request: a MAC under the invitation secret, and a signature by the device's own key.
Map<String, dynamic> buildPairRequest(Map<String, dynamic> fields, Uint8List signSk, Uint8List secret) {
  if (secret.length != 32) throw ArgumentError('An invitation secret is 32 bytes');
  final unsigned = <String, dynamic>{'type': 'pair_request', 'v': wireVersion, ...fields};
  final bytes = coveredBytes(unsigned, _requestUnsigned);
  return {...unsigned, 'mac': b64u(auth(bytes, secret)), 'sig': signBytes(bytes, signSk)};
}

/// What binds a confirmation or a decline to the request it answers (spec
/// 7.4): BLAKE2b-256 over the request without mac and sig, canonicalized.
String requestHash(Map<String, dynamic> request) => b64u(blake2b(coveredBytes(request, _requestUnsigned)));

/// The checks a device makes on a confirmation (spec 7.4, step 5): the
/// identity key signed the certificate, the identity is the one named in the
/// invitation, the node key in the certificate signed the confirmation, and
/// the confirmation answers this device's own request.
bool verifyPairConfirm(Object? confirm, String inviteFingerprint, String ownRequestHash) {
  if (!matches('pairConfirm', confirm)) return false;
  final c = confirm as Map<String, dynamic>;
  if (c['v'] != wireVersion) return false;
  final cert = c['node_cert'];
  if (!verifyNodeCert(cert)) return false;
  final certificate = cert as Map<String, dynamic>;
  if (fingerprintOf(publicKeyFrom(certificate['identity_pk'])!) != inviteFingerprint) return false;
  final nodeSignPk = publicKeyFrom(certificate['node_sign_pk']);
  if (nodeSignPk == null || !verifyObject(c, nodeSignPk)) return false;
  return c['request'] == ownRequestHash;
}

/// A device accepts a decline only if its MAC verifies under the invitation secret and it names the device's own request.
bool verifyPairDecline(Object? decline, Uint8List secret, String ownRequestHash) {
  if (!matches('pairDecline', decline) || secret.length != 32) return false;
  final d = decline as Map<String, dynamic>;
  if (d['v'] != wireVersion || d['request'] != ownRequestHash) return false;
  try {
    return authVerify(fromB64u(d['mac'] as String), coveredBytes(d, const ['mac']), secret);
  } on Object {
    return false;
  }
}
