// The wire layer against test/vectors.json: what the reference implementation
// (TypeScript, in this repository) computes for the same inputs. Every answer
// must be the same, byte for byte.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pai_device/src/base32.dart';
import 'package:pai_device/src/crypto.dart';
import 'package:pai_device/src/envelope.dart';
import 'package:pai_device/src/jcs.dart';
import 'package:pai_device/src/message.dart';
import 'package:pai_device/src/pairing.dart';
import 'package:pai_device/src/protocol_data.dart';
import 'package:pai_device/src/relay.dart';
import 'package:pai_device/src/schema.dart';
import 'package:pai_device/src/signed.dart';
import 'package:pai_device/src/taxonomy.dart';
import 'package:pai_device/src/time.dart';
import 'package:test/test.dart' hide matches;

T? attempt<T>(T Function() fn) {
  try {
    return fn();
  } on Object {
    return null;
  }
}

String hex(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
Uint8List unhex(String text) => Uint8List.fromList([for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16)]);

void main() {
  late Map<String, dynamic> v;

  setUpAll(() async {
    await ensureCrypto();
    v = parseJson(File('test/vectors.json').readAsStringSync()) as Map<String, dynamic>;
  });

  test('the vectors are for the protocol commit this SDK embeds', () {
    expect(v['protocol_commit'], protocolCommit);
  });

  group('canonical JSON', () {
    test('every case as the reference writes it', () {
      final cases = v['jcs'] as List;
      expect(cases.length, greaterThan(1000));
      for (final c in cases) {
        expect(attempt(() => canonicalize(parseJson(c['text'] as String))), c['canonical'], reason: c['text'] as String);
      }
    });

    test('what is not JSON is refused', () {
      for (final text in v['not_json'] as List) {
        expect(() => parseJson(text as String), throwsA(isA<WireFormatError>()), reason: jsonEncode(text));
      }
    });

    test('values that have no canonical form', () {
      expect(() => canonicalize(double.nan), throwsA(isA<CanonicalizationError>()));
      expect(() => canonicalize(double.infinity), throwsA(isA<CanonicalizationError>()));
      expect(() => canonicalize({1: 'a'}), throwsA(isA<CanonicalizationError>()));
      expect(() => canonicalize(DateTime(2026)), throwsA(isA<CanonicalizationError>()));
      expect(() => canonicalize(String.fromCharCode(0xD800)), throwsA(isA<CanonicalizationError>()));
    });

    test('numbers are held as the node holds them', () {
      final parsed = parseJson('{"a":2.0,"b":1e2,"c":9007199254740993,"d":1.5,"e":-0.0}') as Map<String, dynamic>;
      expect(parsed, {'a': 2, 'b': 100, 'c': 9007199254740992, 'd': 1.5, 'e': 0});
      expect([parsed['a'], parsed['b'], parsed['c'], parsed['e']].every((n) => n is int), isTrue);
    });
  });

  group('encodings', () {
    test('base32', () {
      for (final c in v['base32'] as List) {
        expect(base32Encode(unhex(c['hex'] as String)), c['text']);
      }
    });

    test('what a person typed', () {
      for (final c in v['typed'] as List) {
        expect(attempt(() => normalizeTyped(c['text'] as String)), c['normalized'], reason: jsonEncode(c['text']));
      }
    });

    test('base64url is strict', () {
      for (final c in v['b64u'] as List) {
        final bytes = attempt(() => fromB64u(c['text'] as String));
        expect(bytes == null ? null : hex(bytes), c['hex'], reason: jsonEncode(c['text']));
        if (bytes != null) expect(b64u(bytes), c['text']);
      }
    });
  });

  group('envelopes', () {
    test('opens what the reference sealed, and refuses what it refuses', () {
      final keys = v['keys']['recipient'] as Map<String, dynamic>;
      final pk = fromB64u(keys['enc_pk'] as String);
      final sk = fromB64u(keys['enc_sk'] as String);
      for (final c in v['envelopes'] as List) {
        expect(attempt(() => openEnvelope(fromB64u(c['envelope'] as String), pk, sk)), c['plaintext'], reason: c['note'] as String);
      }
    });

    test('seals to one of four lengths and reads its own', () {
      final pair = newEncryptionKey();
      for (final (length, size) in [(0, 1072), (1023, 1072), (1024, 4144), (4095, 4144), (4096, 16432), (16383, 16432), (16384, 65584), (65535, 65584)]) {
        final text = 'x' * length;
        final sealed = sealEnvelope(text, pair.publicKey);
        expect(sealed.length, size);
        expect(openEnvelope(sealed, pair.publicKey, pair.secretKey), text);
      }
      expect((v['seal_overflow'] as Map)['error'], isTrue);
      expect(() => sealEnvelope('x' * 65536, pair.publicKey), throwsA(isA<EnvelopeError>()));
      expect(() => sealEnvelope('{}', Uint8List(32)), throwsA(isA<EnvelopeError>()));
      expect(usableEncryptionKey(Uint8List(32)), isFalse);
      expect(usableEncryptionKey(pair.publicKey), isTrue);
    });
  });

  group('signatures', () {
    test('verifies exactly what the reference verifies', () {
      final pk = fromB64u(v['keys']['signer']['sign_pk'] as String);
      for (final c in v['signed'] as List) {
        expect(verifyObject(c['object'] as Map<String, dynamic>, pk), c['valid'], reason: c['note'] as String);
      }
    });

    test('covers the same bytes and signs the same signature', () {
      final covered = v['covered'] as Map<String, dynamic>;
      final object = covered['object'] as Map<String, dynamic>;
      expect(utf8.decode(coveredBytes(object, (covered['without'] as List).cast<String>())), covered['text']);
      final unsigned = {...object}..remove('sig');
      expect(signObject(unsigned, fromB64u(v['keys']['signer']['sign_sk'] as String))['sig'], object['sig']);
      expect(() => signObject(object, fromB64u(v['keys']['signer']['sign_sk'] as String)), throwsStateError);
    });
  });

  group('relay', () {
    test('request signatures', () {
      final sk = fromB64u(v['keys']['signer']['sign_sk'] as String);
      for (final c in v['relay_auth'] as List) {
        final body = c['body'] == null ? null : utf8Bytes(c['body'] as String);
        final now = (c['now_ms'] as num).toInt();
        expect(utf8.decode(relaySigningBytes(c['method'] as String, c['target'] as String, now ~/ 1000, body)), c['signing_text']);
        expect(relayAuthHeader(c['method'] as String, c['target'] as String, body, sk, now), c['header']);
      }
    });

    test('addresses', () {
      final cases = v['relay_urls'] as List;
      expect(cases.length, greaterThan(60));
      for (final c in cases) {
        expect(attempt(() => normalizeRelayUrl(c['url'])), c['normalized'], reason: jsonEncode(c['url']));
        expect(isPublicRelayHost(c['url'] as String), c['public'], reason: jsonEncode(c['url']));
      }
      expect(() => normalizeRelayUrl(5), throwsA(isA<RelayError>()));
    });

    test('the mapping for a relay under test', () {
      expect(parseDevMap('https://relay.pai.test=http://127.0.0.1:4725'), {'https://relay.pai.test': 'http://127.0.0.1:4725'});
      expect(parseDevMap(' https://Relay.pai.test/=http://localhost:1 , https://b.pai.test=http://[::1]:2/'), {'https://relay.pai.test': 'http://localhost:1', 'https://b.pai.test': 'http://[::1]:2'});
      expect(parseDevMap(null), isEmpty);
      for (final bad in ['https://relay.pai.test=http://10.0.0.1:80', 'https://relay.pai.test=https://127.0.0.1:1', 'https://relay.pai.test=http://127.0.0.1:1/path', 'https://relay.pai.test=http://user@127.0.0.1:1', 'https://relay.pai.test=http://127.0.0.1.evil.example:1', 'nonsense', 'http://a.test=http://127.0.0.1:1']) {
        expect(() => parseDevMap(bad), throwsA(anyOf(isA<FormatException>(), isA<RelayError>())), reason: bad);
      }
    });
  });

  group('categories', () {
    test('filters', () {
      for (final c in v['taxonomy']['matches'] as List) {
        expect(filterMatches(c[0] as String, c[1] as String), c[2], reason: '${c[0]} matches ${c[1]}');
      }
      for (final c in v['taxonomy']['covers'] as List) {
        expect(filterCovers(c[0] as String, c[1] as String), c[2], reason: '${c[0]} covers ${c[1]}');
      }
    });

    test('what was granted against what was asked for', () {
      for (final c in v['within'] as List) {
        expect(accessWithin(c['granted'] as List, c['requested'] as List), c['within'], reason: jsonEncode(c['granted']));
      }
    });
  });

  group('pairing', () {
    late Map<String, dynamic> p;
    setUpAll(() => p = v['pairing'] as Map<String, dynamic>);

    test('fingerprint', () {
      expect(fingerprintOf(fromB64u(p['identity_pk'] as String)), p['fingerprint']);
    });

    test('what a code derives', () {
      for (final c in p['codes'] as List) {
        final d = deriveFromCode(c['code'] as String);
        expect([d.lookupId, b64u(d.dropKey), b64u(d.secret)], [c['lookup_id'], c['drop_key'], c['secret']]);
      }
      for (final c in p['typed_codes'] as List) {
        expect(attempt(() => parsePairingCode(c['text'] as String)), c['code'], reason: jsonEncode(c['text']));
      }
      expect(() => deriveFromCode('0123456789AB\n'), throwsA(isA<PairingError>()));
      expect(() => deriveFromCode('0123456789ab'), throwsA(isA<PairingError>()));
    });

    test('invitations', () {
      for (final c in p['invitations'] as List) {
        expect(attempt(() => decodeInvitation(c['text'] as String, (c['now_ms'] as num).toInt())), c['invite'], reason: c['note'] as String);
      }
    });

    test('drops', () {
      for (final c in p['drops'] as List) {
        final derived = deriveFromCode(c['code'] as String);
        expect(attempt(() => openDrop(fromB64u(c['body'] as String), derived, (c['now_ms'] as num).toInt())), c['invite'], reason: c['note'] as String);
      }
    });

    test('builds the same request, and the same hash of it', () {
      final request = buildPairRequest(p['request_fields'] as Map<String, dynamic>, fromB64u(v['keys']['device_sign_sk'] as String), fromB64u(p['request_secret'] as String));
      expect(request, p['request']);
      expect(matches('pairRequest', request), isTrue);
      expect(requestHash(request), p['request_hash']);
    });

    test('confirmations, declines and certificates', () {
      final own = p['request_hash'] as String;
      for (final c in p['confirms'] as List) {
        expect(verifyPairConfirm(c['confirm'], p['fingerprint'] as String, own), c['valid'], reason: c['note'] as String);
      }
      for (final c in p['declines'] as List) {
        expect(verifyPairDecline(c['decline'], fromB64u(p['request_secret'] as String), own), c['valid'], reason: c['note'] as String);
      }
      for (final c in p['certs'] as List) {
        expect(verifyNodeCert(c['cert']), c['valid'], reason: c['note'] as String);
      }
    });
  });

  group('stream messages', () {
    test('builds, signs and verifies as the reference does', () {
      final keys = v['keys'] as Map<String, dynamic>;
      for (final c in v['messages'] as List) {
        final m = c['message'] as Map<String, dynamic>;
        final node = c['signer'] == 'node';
        final built = buildMessage(type: m['type'] as String, from: m['from'] as String, to: m['to'] as String, seq: m['seq'] as num, body: m['body'] as Map<String, dynamic>,
            signSk: fromB64u(keys[node ? 'node_sign_sk' : 'device_sign_sk'] as String), nowMs: (c['now_ms'] as num).toInt(), id: m['id'] as String);
        expect(built, m, reason: m['type'] as String);
        expect(verifyMessage(m, fromB64u(keys[node ? 'node_sign_pk' : 'device_sign_pk'] as String)), isTrue);
        expect(verifyMessage(m, fromB64u(keys[node ? 'device_sign_pk' : 'node_sign_pk'] as String)), isFalse);
        expect(matches('inbox', m), isTrue);
      }
    });

    test('message ids and ordering', () {
      final id = newMessageId(1796083200000);
      expect(RegExp(r'^msg_[0-9A-HJKMNP-TV-Z]{26}$').hasMatch(id), isTrue);
      expect(id.substring(0, 14), newMessageId(1796083200000).substring(0, 14));
      expect(id == newMessageId(1796083200000), isFalse);
      expect(newMessageId(1796083200001).compareTo(id) > 0, isTrue);
      expect([placeInStream(3, 3), placeInStream(2, 3), placeInStream(4, 3), placeInStream(5, 3)], ['duplicate', 'duplicate', 'next', 'ahead']);
    });
  });

  group('schemas', () {
    test('agrees with the reference validator on every case', () {
      final bases = v['schema_bases'] as List;
      final cases = v['schema_cases'] as List;
      expect(cases.length, greaterThan(5000));
      var valid = 0;
      for (final c in cases) {
        final base = bases[(c['base'] as num).toInt()] as Map<String, dynamic>;
        expect(base['schema'], c['schema']);
        final changed = jsonDecode(jsonEncode(base['value']));
        final path = c['path'] as List;
        dynamic parent = changed;
        for (final key in path.sublist(0, path.length - 1)) {
          parent = parent[key is num ? key.toInt() : key];
        }
        final last = path.last;
        if (c['op'] == 'delete') {
          if (parent is List) {
            parent.removeAt((last as num).toInt());
          } else {
            (parent as Map).remove(last);
          }
        } else {
          parent[last is num ? last.toInt() : last] = c['value'];
        }
        final verdict = matches(c['schema'] as String, parseJson(jsonEncode(changed)));
        if (verdict) valid++;
        expect(verdict, c['valid'], reason: '${c['schema']} base ${c['base']} ${c['op']} ${jsonEncode(path)} ${c['op'] == 'set' ? jsonEncode(c['value']) : ''}');
      }
      expect(valid, greaterThan(500));
      for (final c in bases) {
        expect(matches(c['schema'] as String, c['value']), isTrue);
      }
      for (final c in v['schema_extras'] as List) {
        expect(matches(c['schema'] as String, c['value']), c['valid'], reason: '${c['schema']} ${jsonEncode(c['value'])}'.padRight(80).substring(0, 80));
      }
    });

    test('nesting has one limit everywhere', () {
      Object nested(int levels) {
        Object value = 1;
        for (var i = 0; i < levels; i++) {
          value = {'v': value};
        }
        return value;
      }

      final invite = (v['pairing']['invitations'] as List).first['invite'] as Map<String, dynamic>;
      expect(matches('pairInvite', invite), isTrue);
      expect(matches('pairInvite', {...invite, 'exp': nested(200)}), isFalse);
      final message = {...(v['messages'] as List).first['message'] as Map<String, dynamic>};
      // A memory without a registered slot: its value may hold anything.
      final memory = {...((message['body'] as Map)['memories'] as List).last as Map<String, dynamic>};
      expect(memory.containsKey('key'), isFalse);
      Map<String, dynamic> withValue(int levels) => {...message, 'body': {'memories': [{...memory, 'value': nested(levels)}]}};
      // The message, its body, the list and the memory are four levels; the value may add 28 more.
      expect(maxDepth, 32);
      expect(matches('inbox', withValue(28)), isTrue);
      expect(matches('inbox', withValue(29)), isFalse);
      expect(() => parseJson('${'[' * 5000}${']' * 5000}'), throwsA(isA<WireFormatError>()));
    });

    test('knows checkpoint, and a seq is below 2^53', () {
      final base = <String, dynamic>{
        'type': 'checkpoint', 'v': '0.1', 'from': 'node', 'to': 'dev_${'0' * 26}', 'id': 'msg_${'0' * 26}', 'seq': 1,
        'sent_at': '2026-12-01T00:00:00Z', 'sig': 'A' * 86, 'body': <String, dynamic>{},
      };
      expect(matches('inbox', base), isTrue);
      expect(matches('inbox', {...base, 'body': {'x': 1}}), isFalse);
      expect(matches('inbox', {...base, 'seq': 9007199254740991}), isTrue);
      expect(matches('inbox', {...base, 'seq': 9007199254740992}), isFalse);
    });

    test('an unknown schema name is a mistake in the program', () {
      expect(() => matches('nope', 1), throwsArgumentError);
    });
  });

  group('time', () {
    test('which strings are dates, and which instant they name', () {
      final cases = v['dates'] as List;
      expect(cases.length, greaterThan(300));
      for (final c in cases) {
        final text = c['text'] as String;
        expect(isDateTime(text), c['valid'], reason: jsonEncode(text));
        // The reference reads an instant only from strings its validator accepted.
        if (c['valid'] == true) expect(parseTime(text), c['ms'], reason: jsonEncode(text));
      }
      expect(parseTime(5), isNull);
      expect(parseTime('2026-02-30T00:00:00Z'), isNull);
    });

    test('writes timestamps as the node does', () {
      for (final c in v['timestamps'] as List) {
        expect(timestamp((c['ms'] as num).toInt()), c['text']);
      }
    });
  });
}
