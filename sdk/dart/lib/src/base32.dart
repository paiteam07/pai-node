/// Crockford base32 as the protocol uses it (spec 7.1): bits most significant
/// first, the last character zero-padded, no "=" and no check character.
library;

import 'dart:typed_data';

import 'crypto.dart';

const String crockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/// Encodes any number of bytes. A final partial group is padded with zero bits.
String base32Encode(Uint8List bytes) {
  final out = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final byte in bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out.write(crockford[(buffer >> (bits - 5)) & 31]);
      bits -= 5;
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out.write(crockford[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

final RegExp _ignored = RegExp(r'[ \t\r\n-]');

/// Reads what a person typed (spec 7.1): case, hyphens and plain spaces are
/// ignored, O is read as 0, I and L as 1, and any other character is refused.
/// Throws [FormatException].
String normalizeTyped(String text) {
  // Only the 26 ASCII letters change case. A general upper-casing would turn "ı" into "I" and "ſ" into "S".
  final units = text.replaceAll(_ignored, '').codeUnits.map((u) => u >= 0x61 && u <= 0x7A ? u - 32 : u).toList();
  final clean = String.fromCharCodes(units).replaceAll('O', '0').replaceAll(RegExp('[IL]'), '1');
  for (var i = 0; i < clean.length; i++) {
    if (!crockford.contains(clean[i])) throw const FormatException('The code contains a character that is not allowed.');
  }
  return clean;
}

/// A new inbox id: 128 random bits as 26 characters (spec 8.1). Never derived from any identity.
String newInboxId() => 'ibx_${base32Encode(randomBytes(16))}';
