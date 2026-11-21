/// Signed JSON objects (spec 7.1): the signature covers the object without its
/// signature members, canonicalized with RFC 8785.
library;

import 'dart:typed_data';

import 'crypto.dart';
import 'jcs.dart';

typedef Json = Map<String, dynamic>;

final RegExp _sigRe = RegExp(r'^[A-Za-z0-9_-]{86}$');
final RegExp _keyRe = RegExp(r'^[A-Za-z0-9_-]{43}$');

/// The bytes a signature or MAC covers: the object without the named members, in canonical form.
Uint8List coveredBytes(Map<String, dynamic> object, List<String> without) {
  final rest = <String, dynamic>{
    for (final entry in object.entries)
      if (!without.contains(entry.key)) entry.key: entry.value,
  };
  return utf8Bytes(canonicalize(rest));
}

String signBytes(Uint8List bytes, Uint8List signSk) => b64u(sign(bytes, signSk));

/// True only for a well-formed signature that verifies. Never throws.
bool verifyBytes(Uint8List bytes, Object? signature, Uint8List signPk) {
  if (signature is! String || !_sigRe.hasMatch(signature) || signPk.length != 32) return false;
  try {
    return verify(fromB64u(signature), bytes, signPk);
  } on Object {
    return false;
  }
}

/// Returns the object with `sig` added. The object must not carry a `sig` yet.
Json signObject(Map<String, dynamic> object, Uint8List signSk) {
  if (object.containsKey('sig')) throw StateError('The object is already signed');
  return {...object, 'sig': signBytes(coveredBytes(object, const ['sig']), signSk)};
}

/// Verifies `sig` over the object without `sig`.
bool verifyObject(Map<String, dynamic> object, Uint8List signPk) {
  Uint8List bytes;
  try {
    bytes = coveredBytes(object, const ['sig']);
  } on Object {
    return false;
  }
  return verifyBytes(bytes, object['sig'], signPk);
}

/// A 32-byte public key from its base64url form, or null if it is not one.
Uint8List? publicKeyFrom(Object? text) {
  if (text is! String || !_keyRe.hasMatch(text)) return null;
  try {
    final bytes = fromB64u(text);
    return bytes.length == 32 ? bytes : null;
  } on Object {
    return null;
  }
}
