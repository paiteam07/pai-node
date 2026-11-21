/// Checks inbox objects against the protocol's own schemas. Nothing that
/// arrives through an inbox is used before it has passed here.
///
/// The schemas are the protocol's JSON Schema files, embedded as text
/// (protocol_data.dart). They are read by a small validator written for
/// exactly the keywords those files use. A keyword it does not know stops the
/// program when the schemas are loaded, so a newer schema can never be half
/// understood. Its verdicts are tested against the reference node's validator
/// on thousands of cases (test/vectors.json).
library;

import 'dart:convert';

import 'protocol_data.dart';
import 'time.dart';

/// Text from an inbox that is not JSON, or not the object it should be.
class WireFormatError implements Exception {
  WireFormatError(this.message);
  final String message;
  @override
  String toString() => 'WireFormatError: $message';
}

/// The deepest nesting accepted in an inbox object. Real ones are a handful of levels deep.
const int maxDepth = 64;

// ---- JSON as the reference implementation reads it ---------------------------------------

const double _two63 = 9223372036854775808.0;
const int _two53 = 9007199254740992;
const int _parseDepth = 1000;

Object? _asEcmaScript(Object? value, int depth) {
  if (depth > _parseDepth) throw WireFormatError('Nested too deeply');
  if (value is int) {
    // ECMAScript holds every number as a double: an integer beyond 2^53 is the nearest one.
    if (value >= -_two53 && value <= _two53) return value;
    final rounded = value.toDouble();
    return rounded.abs() < _two63 ? rounded.toInt() : rounded;
  }
  if (value is double) {
    // 2.0 is the integer 2, and -0 is 0.
    return value.isFinite && value == value.truncateToDouble() && value.abs() < _two63 ? value.toInt() : value;
  }
  if (value is List) {
    for (var i = 0; i < value.length; i++) {
      value[i] = _asEcmaScript(value[i], depth + 1);
    }
    return value;
  }
  if (value is Map) {
    for (final key in value.keys.toList()) {
      value[key] = _asEcmaScript(value[key], depth + 1);
    }
    return value;
  }
  return value;
}

/// Parses JSON as the reference implementation's language does.
///
/// Numbers come out as the values ECMAScript would hold, so that a sequence
/// number written `2.0`, or one beyond 2^53, means the same here as on the
/// node. Throws [WireFormatError] for anything that is not JSON, including a
/// byte order mark.
Object? parseJson(String text) {
  Object? raw;
  try {
    raw = jsonDecode(text);
  } on Object {
    throw WireFormatError('Not JSON');
  }
  return _asEcmaScript(raw, 0);
}

// ---- the validator ---------------------------------------------------------------------------

const Set<String> _annotations = {r'$schema', r'$id', r'$comment', r'$defs', 'title', 'description'};
const Set<String> _keywords = {
  r'$ref', 'type', 'enum', 'const', 'minLength', 'maxLength', 'pattern', 'format', 'minimum', 'maximum', 'items', 'minItems', 'maxItems', 'uniqueItems',
  'properties', 'required', 'additionalProperties', 'propertyNames', 'allOf', 'oneOf', 'not', 'if', 'then', 'else',
};

final Map<String, Map<String, dynamic>> _files = _load();
final Map<String, RegExp> _patterns = {};

Map<String, Map<String, dynamic>> _load() {
  final files = <String, Map<String, dynamic>>{};
  protocolSchemas.forEach((name, text) {
    final schema = jsonDecode(text) as Map<String, dynamic>;
    if (schema[r'$id'] != name) throw StateError('Schema $name does not carry its own name as \$id');
    _checkSchema(schema, name);
    files[name] = schema;
  });
  return files;
}

/// Walks a schema and refuses any keyword this validator does not implement.
void _checkSchema(Object? schema, String where) {
  if (schema is bool) return;
  if (schema is! Map<String, dynamic>) throw StateError('Not a schema at $where');
  for (final entry in schema.entries) {
    final key = entry.key;
    final value = entry.value;
    if (_annotations.contains(key) || key.startsWith('x-pai-')) {
      if (key == r'$defs') (value as Map<String, dynamic>).forEach((name, sub) => _checkSchema(sub, '$where/\$defs/$name'));
      continue;
    }
    if (!_keywords.contains(key)) throw StateError('The schema at $where uses "$key", which this validator does not implement');
    switch (key) {
      case 'properties':
        (value as Map<String, dynamic>).forEach((name, sub) => _checkSchema(sub, '$where/properties/$name'));
      case 'items' || 'additionalProperties' || 'propertyNames' || 'not' || 'if' || 'then' || 'else':
        _checkSchema(value, '$where/$key');
      case 'allOf' || 'oneOf':
        for (final sub in value as List) {
          _checkSchema(sub, '$where/$key');
        }
      case 'format':
        if (value != 'date-time') throw StateError('The schema at $where uses the format "$value", which this validator does not implement');
      case 'pattern':
        _patterns[value as String] = RegExp(value, unicode: true);
      case 'type':
        for (final t in value is List ? value : [value]) {
          if (!const {'null', 'boolean', 'object', 'array', 'number', 'integer', 'string'}.contains(t)) throw StateError('Unknown type "$t" at $where');
        }
    }
  }
}

bool _isType(String type, Object? v) => switch (type) {
      'null' => v == null,
      'boolean' => v is bool,
      'object' => v is Map,
      'array' => v is List,
      'string' => v is String,
      'number' => v is num && v.isFinite,
      'integer' => v is int || (v is double && v.isFinite && v == v.truncateToDouble()),
      _ => false,
    };

/// Equality as JSON Schema defines it: by value, with 1 equal to 1.0.
bool _same(Object? a, Object? b) {
  if (a is num && b is num) return a == b;
  if (a is List && b is List) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (!_same(a[i], b[i])) return false;
    }
    return true;
  }
  if (a is Map && b is Map) {
    if (a.length != b.length) return false;
    for (final key in a.keys) {
      if (!b.containsKey(key) || !_same(a[key], b[key])) return false;
    }
    return true;
  }
  return a == b;
}

Object? _resolve(String ref, String file) {
  final hash = ref.indexOf('#');
  final name = hash < 0 ? ref : ref.substring(0, hash);
  final pointer = hash < 0 ? '' : ref.substring(hash + 1);
  final target = name.isEmpty ? file : name;
  Object? node = _files[target];
  if (node == null) throw StateError('Unknown schema "$target"');
  if (pointer.isNotEmpty) {
    for (final part in pointer.substring(1).split('/')) {
      node = (node as Map<String, dynamic>)[part];
      if (node == null) throw StateError('Nothing at "$ref"');
    }
  }
  return node;
}

bool _valid(Object? schema, Object? v, String file) {
  if (schema is bool) return schema;
  final s = schema as Map<String, dynamic>;
  for (final entry in s.entries) {
    final rule = entry.value;
    switch (entry.key) {
      case r'$ref':
        final ref = rule as String;
        final hash = ref.indexOf('#');
        final name = hash < 0 ? ref : ref.substring(0, hash);
        // References inside the target are read relative to the file it is in.
        if (!_valid(_resolve(ref, file), v, name.isEmpty ? file : name)) return false;
      case 'type':
        if (!(rule is List ? rule.any((t) => _isType(t as String, v)) : _isType(rule as String, v))) return false;
      case 'enum':
        if (!(rule as List).any((option) => _same(option, v))) return false;
      case 'const':
        if (!_same(rule, v)) return false;
      case 'minLength':
        if (v is String && v.runes.length < (rule as num)) return false;
      case 'maxLength':
        if (v is String && v.runes.length > (rule as num)) return false;
      case 'pattern':
        if (v is String && !_patterns[rule as String]!.hasMatch(v)) return false;
      case 'format':
        if (v is String && !isDateTime(v)) return false;
      case 'minimum':
        if (v is num && v < (rule as num)) return false;
      case 'maximum':
        if (v is num && v > (rule as num)) return false;
      case 'items':
        if (v is List && !v.every((item) => _valid(rule, item, file))) return false;
      case 'minItems':
        if (v is List && v.length < (rule as num)) return false;
      case 'maxItems':
        if (v is List && v.length > (rule as num)) return false;
      case 'uniqueItems':
        if (rule == true && v is List) {
          for (var i = 0; i < v.length; i++) {
            for (var j = i + 1; j < v.length; j++) {
              if (_same(v[i], v[j])) return false;
            }
          }
        }
      case 'properties':
        if (v is Map) {
          for (final property in (rule as Map<String, dynamic>).entries) {
            if (v.containsKey(property.key) && !_valid(property.value, v[property.key], file)) return false;
          }
        }
      case 'required':
        if (v is Map && !(rule as List).every(v.containsKey)) return false;
      case 'additionalProperties':
        if (v is Map) {
          final known = (s['properties'] as Map<String, dynamic>?) ?? const {};
          for (final key in v.keys) {
            if (!known.containsKey(key) && !_valid(rule, v[key], file)) return false;
          }
        }
      case 'propertyNames':
        if (v is Map && !v.keys.every((key) => _valid(rule, key, file))) return false;
      case 'allOf':
        if (!(rule as List).every((sub) => _valid(sub, v, file))) return false;
      case 'oneOf':
        if ((rule as List).where((sub) => _valid(sub, v, file)).length != 1) return false;
      case 'not':
        if (_valid(rule, v, file)) return false;
      case 'if':
        final branch = _valid(rule, v, file) ? s['then'] : s['else'];
        if (branch != null && !_valid(branch, v, file)) return false;
      default:
        break; // then, else, and annotations
    }
  }
  return true;
}

bool _tooDeep(Object? value, int left) {
  if (value is! Map && value is! List) return false;
  if (left == 0) return true;
  final children = value is Map ? value.values : value as List;
  return children.any((child) => _tooDeep(child, left - 1));
}

const Map<String, String> _named = {
  'inbox': 'inbox.schema.json',
  'pairInvite': r'identity.schema.json#/$defs/pairInvite',
  'pairRequest': r'identity.schema.json#/$defs/pairRequest',
  'pairConfirm': r'identity.schema.json#/$defs/pairConfirm',
  'pairDecline': r'identity.schema.json#/$defs/pairDecline',
  'nodeCert': r'identity.schema.json#/$defs/nodeCert',
};

/// Reads the embedded schemas now. Throws [StateError] if they use anything this validator does not implement.
void loadSchemas() {
  if (_files.isEmpty) throw StateError('No protocol schemas are embedded');
}

/// Whether a value is valid under one of the named schemas: `inbox`,
/// `pairInvite`, `pairRequest`, `pairConfirm`, `pairDecline`, `nodeCert`.
bool matches(String schema, Object? value) {
  final ref = _named[schema];
  if (ref == null) throw ArgumentError('Unknown schema "$schema"');
  // Refused before validation: every implementation must agree on what is too deep, whatever its own limits.
  if (_tooDeep(value, maxDepth)) return false;
  final file = ref.split('#').first;
  return _valid(_resolve(ref, file), value, file);
}
