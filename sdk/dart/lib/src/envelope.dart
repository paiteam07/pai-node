/// Inbox envelopes (spec 8.3):
///
///     envelope = crypto_box_seal(sodium_pad(plaintext), recipient_encryption_key)
///
/// The plaintext is padded up to the smallest of four block sizes, so a relay
/// learns only which of four lengths a message has.
library;

import 'dart:typed_data';

import 'crypto.dart';

const List<int> blockSizes = [1024, 4096, 16384, 65536];
const int _sealBytes = 48; // crypto_box_SEALBYTES
final List<int> envelopeSizes = [for (final b in blockSizes) b + _sealBytes];

/// The longest plaintext one envelope can carry. sodium_pad always adds at
/// least one byte, so a block of 65,536 holds 65,535 bytes of content.
final int maxPlaintextBytes = blockSizes.last - 1;

class EnvelopeError implements Exception {
  EnvelopeError(this.message);
  final String message;
  @override
  String toString() => 'EnvelopeError: $message';
}

bool isEnvelopeSize(int length) => envelopeSizes.contains(length);

/// Seals one inbox object, given as its JSON text, to the recipient's encryption key.
Uint8List sealEnvelope(String plaintext, Uint8List recipientEncPk) {
  if (!isWellFormed(plaintext)) throw EnvelopeError('The message is not well-formed text');
  final bytes = utf8Bytes(plaintext);
  final block = blockSizes.where((b) => bytes.length < b).firstOrNull;
  if (block == null) throw EnvelopeError('The message is too large for one envelope (${bytes.length} bytes, at most $maxPlaintextBytes)');
  final padded = pad(bytes, block);
  if (padded.length != block) throw EnvelopeError('Padding produced an unexpected length');
  try {
    return seal(padded, recipientEncPk);
  } on Object {
    throw EnvelopeError('The recipient key cannot be sealed to');
  }
}

/// Opens an envelope with the recipient's key pair and returns the JSON text.
/// Throws [EnvelopeError] for a wrong length, a failed decryption, bad padding
/// or bytes that are not UTF-8.
String openEnvelope(Uint8List envelope, Uint8List encPk, Uint8List encSk) {
  if (!isEnvelopeSize(envelope.length)) throw EnvelopeError('The envelope does not have one of the four allowed lengths');
  try {
    final padded = sealOpen(envelope, encPk, encSk);
    return utf8Strict(unpad(padded, padded.length));
  } on Object {
    throw EnvelopeError('The envelope could not be opened');
  }
}
