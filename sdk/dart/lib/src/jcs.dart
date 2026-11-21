/// JSON Canonicalization Scheme (RFC 8785). Every signature and MAC in the
/// protocol covers an object in this form (spec 7.1).
///
/// RFC 8785 writes numbers and strings the way ECMAScript does, and orders
/// member names by UTF-16 code units. Dart strings are UTF-16 and Dart
/// formats a double with the same shortest digits, so both carry over; what
/// differs (a trailing ".0" on whole doubles) is handled here.
library;

import 'crypto.dart' show isWellFormed;

/// The value has no canonical form.
class CanonicalizationError implements Exception {
  CanonicalizationError(this.message);
  final String message;
  @override
  String toString() => 'CanonicalizationError: $message';
}

const int _maxDepth = 1000;
const int _two53 = 9007199254740992;

/// The canonical JSON text of a value made of null, bool, num, String, List
/// and Map with String keys. Throws [CanonicalizationError] for anything else.
String canonicalize(Object? value) {
  final out = StringBuffer();
  _write(value, out, 0);
  return out.toString();
}

void _write(Object? value, StringBuffer out, int depth) {
  if (depth > _maxDepth) throw CanonicalizationError('The value is nested too deeply');
  if (value == null) {
    out.write('null');
  } else if (value is bool) {
    out.write(value ? 'true' : 'false');
  } else if (value is num) {
    out.write(_number(value));
  } else if (value is String) {
    _string(value, out);
  } else if (value is List) {
    out.write('[');
    for (var i = 0; i < value.length; i++) {
      if (i > 0) out.write(',');
      _write(value[i], out, depth + 1);
    }
    out.write(']');
  } else if (value is Map) {
    final keys = <String>[];
    for (final key in value.keys) {
      if (key is! String) throw CanonicalizationError('Member names must be strings');
      keys.add(key);
    }
    // String.compareTo orders by UTF-16 code units, which is the order RFC 8785 asks for.
    keys.sort();
    out.write('{');
    for (var i = 0; i < keys.length; i++) {
      if (i > 0) out.write(',');
      _string(keys[i], out);
      out.write(':');
      _write(value[keys[i]], out, depth + 1);
    }
    out.write('}');
  } else {
    throw CanonicalizationError('A value of type ${value.runtimeType} has no canonical form');
  }
}

String _number(num value) {
  // ECMAScript holds every number as a double. An integer up to 2^53 is written digit for digit; a
  // larger one is written as the double nearest to it, which is what the signer on the other side wrote.
  if (value is int && value >= -_two53 && value <= _two53) return value.toString();
  final x = value.toDouble();
  if (!x.isFinite) throw CanonicalizationError('A number that is not finite has no canonical form');
  if (x == 0) return '0';
  final text = x.toString();
  return text.endsWith('.0') ? text.substring(0, text.length - 2) : text;
}

const String _hex = '0123456789abcdef';

void _string(String text, StringBuffer out) {
  if (!isWellFormed(text)) throw CanonicalizationError('A string with a lone surrogate has no canonical form');
  out.write('"');
  var start = 0;
  for (var i = 0; i < text.length; i++) {
    final unit = text.codeUnitAt(i);
    String? escape;
    switch (unit) {
      case 0x08:
        escape = r'\b';
      case 0x09:
        escape = r'\t';
      case 0x0A:
        escape = r'\n';
      case 0x0C:
        escape = r'\f';
      case 0x0D:
        escape = r'\r';
      case 0x22:
        escape = r'\"';
      case 0x5C:
        escape = r'\\';
      default:
        if (unit < 0x20) escape = '\\u00${_hex[unit >> 4]}${_hex[unit & 15]}';
    }
    if (escape != null) {
      out
        ..write(text.substring(start, i))
        ..write(escape);
      start = i + 1;
    }
  }
  out
    ..write(text.substring(start))
    ..write('"');
}
