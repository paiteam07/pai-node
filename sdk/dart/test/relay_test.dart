// The relay client against servers that misbehave. A relay is not trusted, so
// none of this may hang or crash a product.
//
// A port of sdk/python/tests/test_relay.py.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pai_device/src/crypto.dart';
import 'package:pai_device/src/relay.dart';
import 'package:test/test.dart' hide matches;

const String url = 'https://relay.pai.test';
final String inbox = 'ibx_${'0' * 26}';
const int fixedNow = 1796000000000;

typedef Respond = FutureOr<void> Function(Connection connection, List<int> request);

/// One accepted connection, written to without caring whether the client is still there.
class Connection {
  Connection(this._socket) {
    // The client cuts connections off at its deadline: that is the point of these tests, not an error in them.
    _socket.done.then((_) => _open = false, onError: (Object _) => _open = false);
  }

  final Socket _socket;
  bool _open = true;
  bool get isOpen => _open;

  Future<void> send(List<int> bytes) async {
    if (!_open) return;
    try {
      _socket.add(bytes);
      await _socket.flush();
    } on Object {
      _open = false;
    }
  }

  void close() {
    _open = false;
    _socket.destroy();
  }
}

/// Answers each connection with whatever `respond(connection, requestBytes)` writes.
class Server {
  Server._(this._listener, this._respond, this._read) {
    _listener.listen(_one);
  }

  /// With [read] false the server accepts connections and takes no further notice of them.
  static Future<Server> start(Respond respond, {bool read = true}) async => Server._(await ServerSocket.bind(InternetAddress.loopbackIPv4, 0), respond, read);

  final ServerSocket _listener;
  final Respond _respond;
  final bool _read;
  final List<List<int>> requests = [];
  final List<Connection> _connections = [];
  final Completer<void> _closed = Completer<void>();

  int get port => _listener.port;

  /// Completes when the test is over: what a responder that never answers waits for.
  Future<void> get closed => _closed.future;

  void _one(Socket socket) {
    final connection = Connection(socket);
    _connections.add(connection);
    final data = <int>[];
    var answered = false;
    Future<void> answer() async {
      if (answered) return;
      answered = true;
      requests.add(data);
      try {
        await _respond(connection, data);
      } finally {
        connection.close();
      }
    }

    socket.listen(
      (chunk) {
        if (!_read) return;
        data.addAll(chunk);
        // None of the requests these tests answer carries a body the answer depends on: the head is enough.
        if (_hasHead(data)) answer();
      },
      onError: (Object _) => connection.close(),
      onDone: () {
        if (_read) answer();
      },
      cancelOnError: true,
    );
  }

  static bool _hasHead(List<int> data) {
    for (var i = 3; i < data.length; i++) {
      if (data[i] == 10 && data[i - 1] == 13 && data[i - 2] == 10 && data[i - 3] == 13) return true;
    }
    return false;
  }

  Future<void> close() async {
    if (!_closed.isCompleted) _closed.complete();
    for (final connection in _connections) {
      connection.close();
    }
    await _listener.close();
  }
}

List<int> http(int status, [List<int> body = const [], List<String> headers = const []]) {
  final lines = ['HTTP/1.1 $status X', 'Content-Length: ${body.length}', 'Connection: close', ...headers];
  return [...utf8.encode('${lines.join('\r\n')}\r\n\r\n'), ...body];
}

List<int> ascii(String text) => utf8.encode(text);
Future<void> pause(int ms) => Future<void>.delayed(Duration(milliseconds: ms));

void main() {
  late Server server;

  setUpAll(ensureCrypto);

  Future<Server> serve(Respond respond, {bool read = true}) async {
    final started = await Server.start(respond, read: read);
    addTearDown(started.close);
    return started;
  }

  Future<RelayClient> client(Respond respond, {int timeoutMs = 2000, bool read = true}) async {
    server = await serve(respond, read: read);
    return RelayClient(url, devMap: {url: 'http://127.0.0.1:${server.port}'}, timeout: Duration(milliseconds: timeoutMs), now: () => fixedNow);
  }

  Respond answering(List<int> raw) => (connection, _) => connection.send(raw);

  Uint8List key() => newSigningKey().secretKey;

  Future<RelayError> failure(Future<Object?> call) async {
    try {
      await call;
    } on RelayError catch (error) {
      return error;
    }
    fail('The call did not fail with a RelayError.');
  }

  /// Sends a head that promises a long body, then a byte of it every tenth of a second.
  Respond trickle(int bytes) => (connection, _) async {
        await connection.send(ascii('HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n'));
        for (var i = 0; i < bytes && connection.isOpen; i++) {
          await connection.send(ascii(' '));
          await pause(100);
        }
      };

  test('one deadline for the whole answer however slowly it trickles', () async {
    final relay = await client(trickle(200), timeoutMs: 600);
    final watch = Stopwatch()..start();
    final error = await failure(relay.fetchMessages(inbox, key()));
    expect(error.status, 0);
    expect(watch.elapsedMilliseconds, lessThan(3000), reason: 'each byte did not start the clock again');
  });

  // The Python test for the time spent connecting replaces the client's own connect step, which Dart
  // does not allow. The two tests below take its place: the deadline also covers a server that takes
  // the connection and then does nothing, and one that is slow from the very first byte of its answer.
  test('a server that accepts the connection and never answers', () async {
    final relay = await client((_, _) {}, timeoutMs: 500, read: false);
    final watch = Stopwatch()..start();
    expect((await failure(relay.fetchMessages(inbox, key()))).status, 0);
    expect(watch.elapsedMilliseconds, inInclusiveRange(400, 2500));
    expect(server.requests, isEmpty);
  });

  test('an answer that trickles from its first byte', () async {
    final head = ascii('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Padding: ${'p' * 200}\r\n');
    final relay = await client((connection, _) async {
      for (var i = 0; i < head.length && connection.isOpen; i++) {
        await connection.send([head[i]]);
        await pause(100);
      }
    }, timeoutMs: 500);
    final watch = Stopwatch()..start();
    expect((await failure(relay.fetchMessages(inbox, key()))).status, 0);
    expect(watch.elapsedMilliseconds, inInclusiveRange(400, 2500));
  });

  test('answers nobody reads may be of any size', () async {
    final large = List<int>.filled(100000, 0x78);
    var relay = await client(answering(http(200, large)));
    await relay.ack(inbox, key(), ['m1']);
    final keys = newSigningKey();
    relay = await client(answering(http(201, large)));
    await relay.createInbox(inbox, keys.publicKey, keys.secretKey);
  });

  test('a server that never answers', () async {
    final relay = await client((_, _) => server.closed, timeoutMs: 500);
    final watch = Stopwatch()..start();
    expect((await failure(relay.getDrop('x' * 43))).status, 0);
    expect(watch.elapsedMilliseconds, lessThan(3000));
    expect(server.requests, hasLength(1), reason: 'the request was read, and then nothing was said');
  });

  test('answers that are not http or not what was asked for', () async {
    final answers = <String, List<int>>{
      'not HTTP at all': ascii('SSH-2.0-OpenSSH\r\n\r\n'),
      'a status that is not a number': ascii('HTTP/1.1 abc OK\r\n\r\n'),
      'nothing': const [],
      'not JSON': http(200, ascii('<html>')),
      'JSON of the wrong shape': http(200, ascii('[1,2]')),
      'a list that is not one': http(200, ascii('{"messages":{"a":1}}')),
      'bytes that are not text': http(200, const [0xff, 0xfe]),
    };
    for (final entry in answers.entries) {
      final relay = await client(answering(entry.value));
      expect((await failure(relay.fetchMessages(inbox, key()))).status, 0, reason: entry.key);
    }
  });

  test('a redirect is not followed', () async {
    final elsewhere = await serve(answering(http(200, ascii('{"messages":[]}'))));
    for (final status in [301, 302, 307, 308]) {
      final relay = await client(answering(http(status, const [], ['Location: http://127.0.0.1:${elsewhere.port}/v1/inboxes/$inbox/messages'])));
      expect((await failure(relay.fetchMessages(inbox, key()))).status, 0, reason: '$status');
    }
    expect(elsewhere.requests, isEmpty, reason: 'nothing was sent to where the redirect pointed');
  });

  test('no more is read than an answer can hold', () async {
    var relay = await client(answering(http(200, List<int>.filled(100000, 0x78))));
    expect((await failure(relay.getDrop('x' * 43))).status, 0);
    relay = await client(answering(http(201, ascii('{"msg_id":"${'a' * 5000}"}'))));
    expect((await failure(relay.deliver(inbox, Uint8List(1072)))).status, 0);
  });

  test('an answer nested absurdly deep does no harm', () async {
    // Dart reads JSON without recursion, so this parses. The one entry it holds is not a message and is dropped.
    final relay = await client(answering(http(200, ascii('{"messages":${'[' * 50000}${']' * 50000}}'))));
    expect(await relay.fetchMessages(inbox, key()), isEmpty);
    final other = await client(answering(http(201, ascii('{"msg_id":${'[' * 50000}${']' * 50000}}'))));
    expect((await failure(other.deliver(inbox, Uint8List(1072)))).status, 0);
  });

  test('retry-after is a small whole number or nothing', () async {
    final cases = <String, int?>{'30': 30, '0': null, '-5': null, '1e9': null, 'abc': null, '٣٠': null, '9999999999': null, ' 7 ': 7, '': null, 'Wed, 21 Oct 2026 07:28:00 GMT': null};
    for (final entry in cases.entries) {
      final sent = entry.key;
      final relay = await client(answering(sent.isEmpty ? http(429) : http(429, const [], ['Retry-After: $sent'])));
      final error = await failure(relay.fetchMessages(inbox, key()));
      expect([error.status, error.retryAfter], [429, entry.value], reason: '"$sent"');
    }
    // Sent twice, it says nothing that can be relied on, and the refusal is still the refusal it was.
    for (final status in [429, 404]) {
      final relay = await client(answering(http(status, const [], ['Retry-After: 5', 'Retry-After: 9'])));
      final error = await failure(relay.fetchMessages(inbox, key()));
      expect([error.status, error.retryAfter], [status, null]);
    }
  });

  test('entries a relay made up badly are dropped one by one', () async {
    final good = b64u(Uint8List(1072));
    final body = '{"messages":[{"msg_id":"m1","cursor":"c1","envelope":"$good"},{"msg_id":"m2","envelope":"$good"},{"msg_id":"bad id","cursor":"c","envelope":"$good"},'
        '{"msg_id":"m4","cursor":"c4","envelope":"not base64!"},7,{"msg_id":5,"cursor":"c","envelope":"$good"}]}';
    final relay = await client(answering(http(200, ascii(body))));
    final messages = await relay.fetchMessages(inbox, key());
    expect([for (final m in messages) m.msgId], ['m1']);
    expect(messages.single.envelope, Uint8List(1072));
  });

  test('requests are signed for the path under the relay prefix', () async {
    final prefixed = await serve(answering(http(200, ascii('{"messages":[]}'))));
    const under = 'https://relay.pai.test/pai';
    final keys = newSigningKey();
    final relay = RelayClient(under, devMap: {under: 'http://127.0.0.1:${prefixed.port}'}, now: () => fixedNow);
    expect(await relay.fetchMessages(inbox, keys.secretKey, limit: 5), isEmpty);
    final head = utf8.decode(prefixed.requests[0]);
    final target = '/pai/v1/inboxes/$inbox/messages?limit=5';
    expect(head, startsWith('GET $target HTTP/1.1\r\n'));
    final line = head.split('\r\n').firstWhere((l) => l.toLowerCase().startsWith('authorization:'));
    final parts = line.split('ts=')[1].split(',sig=');
    expect(parts[0], '1796000000');
    expect(verify(fromB64u(parts[1]), relaySigningBytes('GET', target, 1796000000, null), keys.publicKey), isTrue);
  });

  test('environment proxies are not used', () async {
    final proxy = await serve(answering(http(200, ascii('{"messages":[]}'))));
    final relay = await serve(answering(http(200, ascii('{"messages":[]}'))));
    // A process cannot change its own environment in Dart, so the fetch is made by a second process
    // that is started with the proxy variables set.
    final address = 'http://127.0.0.1:${proxy.port}';
    final result = await Process.run(
      Platform.resolvedExecutable,
      ['test/tool_fetch.dart', '${relay.port}'],
      environment: {for (final name in const ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY']) name: address},
    );
    expect('${result.stdout}'.trim(), 'fetched 0', reason: '${result.stderr}');
    expect(proxy.requests, isEmpty);
    expect(relay.requests, hasLength(1));
  });
}
