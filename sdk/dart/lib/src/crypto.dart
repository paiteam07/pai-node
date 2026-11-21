/// The cryptographic primitives the protocol names (spec 7.1), from libsodium.
///
/// Nothing here is invented: each function is one libsodium call.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:sodium/sodium_sumo.dart';

SodiumSumo? _sodium;

/// Loads libsodium. [PaiDevice.open] calls this; code that uses the wire
/// layer on its own calls it once first.
Future<void> ensureCrypto() async {
  _sodium ??= await SodiumSumoInit.init();
}

/// libsodium. On the Dart VM and in Flutter apps it loads at once, on first use.
SodiumSumo get sodium {
  final loaded = _sodium;
  if (loaded != null) return loaded;
  final result = SodiumSumoInit.init();
  if (result is SodiumSumo) return _sodium = result;
  throw StateError('libsodium is not loaded yet. Await ensureCrypto() first.');
}

final RegExp _b64uRe = RegExp(r'^[A-Za-z0-9_-]*$');

/// base64url without padding (spec 7.1).
String b64u(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

/// Decodes base64url without padding. Refuses anything that is not the one
/// canonical encoding of its bytes. Throws [FormatException].
Uint8List fromB64u(String text) {
  if (!_b64uRe.hasMatch(text) || text.length % 4 == 1) throw const FormatException('Not base64url');
  final bytes = base64Url.decode(text + '=' * ((4 - text.length % 4) % 4));
  if (b64u(bytes) != text) throw const FormatException('Not canonical base64url');
  return bytes;
}

/// Unkeyed BLAKE2b, as libsodium's crypto_generichash.
Uint8List blake2b(Uint8List data, [int size = 32]) => sodium.crypto.genericHash(message: data, outLen: size);

T _withKey<T>(Uint8List key, T Function(SecureKey key) use) {
  final secure = sodium.secureCopy(key);
  try {
    return use(secure);
  } finally {
    secure.dispose();
  }
}

/// crypto_auth.
Uint8List auth(Uint8List message, Uint8List key) => _withKey(key, (k) => sodium.crypto.auth(message: message, key: k));

/// crypto_auth_verify, in constant time. Never throws.
bool authVerify(Uint8List tag, Uint8List message, Uint8List key) {
  if (tag.length != sodium.crypto.auth.bytes || key.length != sodium.crypto.auth.keyBytes) return false;
  try {
    return _withKey(key, (k) => sodium.crypto.auth.verify(tag: tag, message: message, key: k));
  } on Object {
    return false;
  }
}

/// A key pair as the protocol's objects carry it: both halves as bytes.
class KeyBytes {
  const KeyBytes(this.publicKey, this.secretKey);
  final Uint8List publicKey;
  final Uint8List secretKey;
}

KeyBytes _extract(KeyPair pair) {
  try {
    return KeyBytes(Uint8List.fromList(pair.publicKey), pair.secretKey.extractBytes());
  } finally {
    pair.secretKey.dispose();
  }
}

/// A new Ed25519 key pair. The secret key is the 64 bytes libsodium uses.
KeyBytes newSigningKey() => _extract(sodium.crypto.sign.keyPair());

/// A new X25519 key pair.
KeyBytes newEncryptionKey() => _extract(sodium.crypto.box.keyPair());

/// A detached Ed25519 signature.
Uint8List sign(Uint8List message, Uint8List signSk) => _withKey(signSk, (k) => sodium.crypto.sign.detached(message: message, secretKey: k));

/// True only for a signature that verifies. Never throws.
bool verify(Uint8List signature, Uint8List message, Uint8List signPk) {
  if (signature.length != 64 || signPk.length != 32) return false;
  try {
    return sodium.crypto.sign.verifyDetached(message: message, signature: signature, publicKey: signPk);
  } on Object {
    return false;
  }
}

/// crypto_box_seal.
Uint8List seal(Uint8List message, Uint8List encPk) => sodium.crypto.box.seal(message: message, publicKey: encPk);

/// crypto_box_seal_open. Throws if the box does not open.
Uint8List sealOpen(Uint8List box, Uint8List encPk, Uint8List encSk) =>
    _withKey(encSk, (k) => sodium.crypto.box.sealOpen(cipherText: box, publicKey: encPk, secretKey: k));

/// Whether a message can be sealed to this X25519 key. A key of small order
/// (all zeros, for example) has the right length but makes sealing fail, so a
/// key taken from someone else is checked before anything depends on it.
bool usableEncryptionKey(Uint8List encPk) {
  if (encPk.length != 32) return false;
  try {
    seal(Uint8List(1), encPk);
    return true;
  } on Object {
    return false;
  }
}

/// sodium_pad.
Uint8List pad(Uint8List data, int block) => sodium.pad(data, block);

/// sodium_unpad. Throws for invalid padding.
Uint8List unpad(Uint8List data, int block) => sodium.unpad(data, block);

/// crypto_pwhash with Argon2id (version 1.3).
Uint8List argon2id(String password, Uint8List salt, int opsLimit, int memLimit, [int size = 32]) {
  final key = sodium.crypto.pwhash.callStr(outLen: size, password: password, salt: salt, opsLimit: opsLimit, memLimit: memLimit, alg: CryptoPwhashAlgorithm.argon2id13);
  try {
    return key.extractBytes();
  } finally {
    key.dispose();
  }
}

/// crypto_aead_xchacha20poly1305_ietf_decrypt. Throws if it does not verify.
Uint8List aeadDecrypt(Uint8List cipherText, Uint8List additionalData, Uint8List nonce, Uint8List key) =>
    _withKey(key, (k) => sodium.crypto.aeadXChaCha20Poly1305IETF.decrypt(cipherText: cipherText, nonce: nonce, key: k, additionalData: additionalData));

/// Random bytes from libsodium.
Uint8List randomBytes(int count) => sodium.randombytes.buf(count);

/// The bytes of a string in UTF-8.
Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

/// Whether a string has no lone surrogate, which is to say it can be written as UTF-8.
bool isWellFormed(String text) {
  for (var i = 0; i < text.length; i++) {
    final unit = text.codeUnitAt(i);
    if (unit >= 0xD800 && unit <= 0xDBFF) {
      if (i + 1 >= text.length) return false;
      final next = text.codeUnitAt(i + 1);
      if (next < 0xDC00 || next > 0xDFFF) return false;
      i++;
    } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
      return false;
    }
  }
  return true;
}

/// Decodes UTF-8 strictly. A byte order mark is kept as a character, not
/// stripped: it is not JSON, and text that starts with one is then refused
/// like any other that is not. Throws [FormatException].
String utf8Strict(Uint8List bytes) {
  const decoder = Utf8Decoder(allowMalformed: false);
  if (bytes.length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
    return '﻿${decoder.convert(bytes, 3)}';
  }
  return decoder.convert(bytes);
}
