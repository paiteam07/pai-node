/// Talking to a relay (spec 8.2).
///
/// The relay is not trusted: every response is read with a size cap and
/// checked for shape before use, and nothing it returns is believed beyond
/// "here are some bytes". What the bytes say is verified end to end by the
/// caller.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'crypto.dart';
import 'envelope.dart';
import 'signed.dart';

const int relayAuthWindowSeconds = 300;
const int _dropMaxBytes = 4096;

// A relay address as this implementation accepts it: https, a host name of plain ASCII labels, an optional
// port, and an optional path of plain segments. The spec's own pattern allows more. Anything outside this
// grammar would have to be rewritten before use (international names, numbers in other bases, "..", percent
// escapes), and two implementations that rewrite differently would disagree about which relay an address
// names. So such an address is refused instead. The TypeScript and Python SDKs use the same expression.
final RegExp _relayUrlRe = RegExp(
    r'^https://([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)(?::([0-9]{1,5}))?((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*)/?$');
final RegExp _opaqueRe = RegExp(r'^[A-Za-z0-9_-]{1,64}$');
final RegExp _retryRe = RegExp(r'^[0-9]{1,9}$');
final RegExp _internalSuffixRe = RegExp(r'(?:^|\.)(?:localhost|local|internal|lan|home|intranet|corp|test|invalid|example)$');
final RegExp _decimalRe = RegExp(r'^[0-9]+$');
final RegExp _hexRe = RegExp(r'^0x[0-9a-f]*$');
final RegExp _devTargetRe = RegExp(r'^http://(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?/?$');

/// The relay refused (its HTTP status), or could not be reached, or answered
/// with something unusable (status 0).
class RelayError implements Exception {
  RelayError(this.status, this.message, [this.retryAfter]);
  final int status;
  final String message;

  /// Seconds the relay asked the caller to wait, when it said so.
  final int? retryAfter;
  @override
  String toString() => message;
}

// ---- signed requests ----------------------------------------------------------------------

Uint8List relaySigningBytes(String method, String pathAndQuery, int ts, Uint8List? body) =>
    utf8Bytes('PAI-RELAY/0.1\n${method.toUpperCase()}\n$pathAndQuery\n$ts\n${b64u(blake2b(body ?? Uint8List(0)))}');

/// `Authorization: PAI-Sig ts=<unix seconds>,sig=<base64url>`, signed by the inbox owner's key.
String relayAuthHeader(String method, String pathAndQuery, Uint8List? body, Uint8List signSk, int nowMs) {
  final ts = nowMs ~/ 1000;
  return 'PAI-Sig ts=$ts,sig=${signBytes(relaySigningBytes(method, pathAndQuery, ts, body), signSk)}';
}

// ---- relay addresses ------------------------------------------------------------------------

class _Parts {
  _Parts(this.host, this.port, this.path);
  final String host;
  final String port;
  final String path;
}

_Parts _relayParts(Object? url) {
  final match = url is String && url.length <= 256 ? _relayUrlRe.firstMatch(url) : null;
  if (match == null) throw RelayError(0, 'A relay address is https://, a host name, and optionally a port and a plain path.');
  final port = match.group(2) == null ? '' : int.parse(match.group(2)!).toString();
  if (port.isNotEmpty && (int.parse(port) < 1 || int.parse(port) > 65535)) throw RelayError(0, 'The relay address has a port that does not exist.');
  return _Parts(match.group(1)!.toLowerCase(), port == '443' ? '' : port, match.group(3)!);
}

/// Checks a relay address and returns it in one form: lower-case host, no
/// default port, no trailing slash. Throws [RelayError] for anything else.
String normalizeRelayUrl(Object? url) {
  final p = _relayParts(url);
  return 'https://${p.host}${p.port.isEmpty ? '' : ':${p.port}'}${p.path}';
}

/// Whether a relay address taken from an invitation looks like a public host.
///
/// A service that accepts invitations from its users makes requests to
/// whatever host the invitation names, so it must not be pointed at its own
/// network: hosts that are or end in a number (in any base), single-label
/// names and internal names are refused. This looks at the name only: a
/// public name can still resolve to an internal address. A service with other
/// services around it passes its own rule, and should check what the name
/// resolves to.
bool isPublicRelayHost(String url) {
  String host;
  try {
    host = _relayParts(url).host;
  } on RelayError {
    return false;
  }
  final labels = host.split('.');
  // A host whose last label is a number is read as an IP address by the system's resolver, whatever comes before it.
  if (labels.length < 2 || _decimalRe.hasMatch(labels.last) || _hexRe.hasMatch(labels.last)) return false;
  return !_internalSuffixRe.hasMatch(host);
}

/// Reads a PAI_RELAY_DEV_MAP value: "https://relay.example=http://127.0.0.1:4725", comma separated.
///
/// It lets a relay under test run without a certificate. The protocol objects
/// keep the https address; only the connection goes to the loopback address.
/// A target that is not plain HTTP on a loopback address is refused, so this
/// cannot be used to send traffic anywhere else unencrypted.
Map<String, String> parseDevMap(String? text) {
  final out = <String, String>{};
  for (final entry in (text ?? '').split(',').map((e) => e.trim()).where((e) => e.isNotEmpty)) {
    final at = entry.indexOf('=');
    if (at < 0) throw const FormatException('PAI_RELAY_DEV_MAP entries have the form https://relay=http://127.0.0.1:port');
    final target = _devTargetRe.firstMatch(entry.substring(at + 1));
    if (target == null) throw const FormatException('PAI_RELAY_DEV_MAP may only point at plain HTTP on a loopback address, for example http://127.0.0.1:4725');
    final port = target.group(2);
    out[normalizeRelayUrl(entry.substring(0, at))] = 'http://${target.group(1)}${port == null ? '' : ':${int.parse(port)}'}';
  }
  return out;
}

// ---- the client -------------------------------------------------------------------------------

/// One message as a relay hands it out.
class RelayMessage {
  RelayMessage(this.msgId, this.envelope);
  final String msgId;
  final Uint8List envelope;
}

class _Answer {
  _Answer(this.status, this.body, this.retryAfter);
  final int status;
  final Uint8List body;
  final int? retryAfter;
}

/// The requests of spec 8.2 that a device makes.
abstract interface class RelayApi {
  Future<void> createInbox(String inboxId, Uint8List signPk, Uint8List signSk);
  Future<void> deleteInbox(String inboxId, Uint8List signSk);
  Future<String> deliver(String inboxId, Uint8List envelope);
  Future<List<RelayMessage>> fetchMessages(String inboxId, Uint8List signSk, {int limit});
  Future<void> ack(String inboxId, Uint8List signSk, List<String> msgIds);
  Future<Uint8List?> getDrop(String lookupId);
}

/// A client for the requests of spec 8.2 that a device needs.
///
/// Every request has one deadline for the whole exchange, however slowly the
/// relay answers. Redirects are not followed, and proxy settings in the
/// environment are not used.
class RelayClient implements RelayApi {
  RelayClient(String url, {int Function()? now, Map<String, String>? devMap, this.timeout = const Duration(seconds: 20)})
      : url = normalizeRelayUrl(url),
        _now = now ?? (() => DateTime.now().millisecondsSinceEpoch) {
    final p = _relayParts(this.url);
    _prefix = p.path;
    // With a dev mapping the connection goes to the loopback target; paths and signatures stay the same.
    _connectTo = devMap?[this.url] ?? 'https://${p.host}${p.port.isEmpty ? '' : ':${p.port}'}';
  }

  /// The relay's address as it appears in certificates and invitations.
  final String url;
  final Duration timeout;
  final int Function() _now;
  late final String _prefix;
  late final String _connectTo;

  Future<_Answer> _request(String method, String path, {Uint8List? body, Uint8List? signSk, String? contentType, int cap = 1024, bool discard = false}) async {
    final target = _prefix + path;
    final client = HttpClient()
      ..findProxy = ((_) => 'DIRECT')
      ..connectionTimeout = timeout
      ..autoUncompress = false;
    Future<_Answer> exchange() async {
      final request = await client.openUrl(method, Uri.parse(_connectTo + target));
      // A relay does not redirect. One that tries is not followed, and is no use.
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptEncodingHeader, 'identity');
      if (signSk != null) request.headers.set(HttpHeaders.authorizationHeader, relayAuthHeader(method, target, body, signSk, _now()));
      if (body != null) {
        if (contentType != null) request.headers.set(HttpHeaders.contentTypeHeader, contentType);
        request.contentLength = body.length;
        request.add(body);
      }
      final response = await request.close();
      final status = response.statusCode;
      if (status >= 200 && status < 300) {
        // Nothing in the answer is needed: it is not kept, so its size cannot matter.
        if (discard) return _Answer(status, Uint8List(0), null);
        final data = BytesBuilder(copy: false);
        await for (final chunk in response) {
          data.add(chunk);
          if (data.length > cap) throw RelayError(0, 'The relay sent more than it should.');
        }
        return _Answer(status, data.takeBytes(), null);
      }
      if (status >= 300 && status < 400) throw RelayError(0, 'The relay could not be reached.');
      // Whole seconds only, as the spec's relay sends them. Anything else is read as no advice at all.
      // A header sent twice says nothing that can be relied on.
      final sent = response.headers['retry-after'];
      final header = (sent != null && sent.length == 1 ? sent.single : '').replaceAll(RegExp(r'^[ \t]+|[ \t]+$'), '');
      final retry = _retryRe.hasMatch(header) ? int.parse(header) : 0;
      return _Answer(status, Uint8List(0), retry > 0 ? retry : null);
    }

    try {
      // One deadline for the whole exchange: connecting, sending and reading. Without it a relay that
      // sends a byte now and then could hold a request open for as long as it liked.
      return await exchange().timeout(timeout);
    } on RelayError {
      rethrow;
    } on Object {
      // Unreachable, cut off, too slow, or not speaking HTTP: all the same to the caller.
      throw RelayError(0, 'The relay could not be reached.');
    } finally {
      // Closes the connection whatever state it is in, so nothing of a request outlives its deadline.
      client.close(force: true);
    }
  }

  RelayError _fail(_Answer answer) => RelayError(answer.status, 'The relay answered ${answer.status}.', answer.retryAfter);

  Map<String, dynamic> _json(Uint8List data) {
    try {
      final value = jsonDecode(const Utf8Decoder(allowMalformed: false).convert(data));
      if (value is Map<String, dynamic>) return value;
    } on Object {
      // falls through
    }
    throw RelayError(0, 'The relay sent an unusable answer.');
  }

  /// Creates an inbox owned by the key. Repeating the call has no further effect (spec 8.2).
  @override
  Future<void> createInbox(String inboxId, Uint8List signPk, Uint8List signSk) async {
    final body = utf8Bytes(jsonEncode({'owner_pk': b64u(signPk)}));
    final answer = await _request('PUT', '/v1/inboxes/$inboxId', body: body, signSk: signSk, contentType: 'application/json', discard: true);
    if (answer.status != 201 && answer.status != 204) throw _fail(answer);
  }

  @override
  Future<void> deleteInbox(String inboxId, Uint8List signSk) async {
    final answer = await _request('DELETE', '/v1/inboxes/$inboxId', signSk: signSk, discard: true);
    if (answer.status != 204 && answer.status != 404) throw _fail(answer);
  }

  /// Delivers one envelope. Unauthenticated: the relay does not learn who sent it.
  @override
  Future<String> deliver(String inboxId, Uint8List envelope) async {
    if (!isEnvelopeSize(envelope.length)) throw ArgumentError('Not an envelope');
    final answer = await _request('POST', '/v1/inboxes/$inboxId/messages', body: envelope, contentType: 'application/octet-stream');
    if (answer.status != 200 && answer.status != 201) throw _fail(answer);
    final msgId = _json(answer.body)['msg_id'];
    if (msgId is! String || !_opaqueRe.hasMatch(msgId)) throw RelayError(0, 'The relay sent an unusable answer.');
    return msgId;
  }

  /// Fetches waiting messages in arrival order. Entries the relay made up badly are dropped here.
  @override
  Future<List<RelayMessage>> fetchMessages(String inboxId, Uint8List signSk, {int limit = 20}) async {
    final count = limit.clamp(1, 50);
    final cap = count * ((envelopeSizes.last * 4 + 2) ~/ 3 + 512) + 1024;
    final answer = await _request('GET', '/v1/inboxes/$inboxId/messages?limit=$count', signSk: signSk, cap: cap);
    if (answer.status != 200) throw _fail(answer);
    final listed = _json(answer.body)['messages'];
    if (listed is! List) throw RelayError(0, 'The relay sent an unusable answer.');
    final out = <RelayMessage>[];
    for (final raw in listed.take(count)) {
      if (raw is! Map) continue;
      final msgId = raw['msg_id'];
      final cursor = raw['cursor'];
      final envelope = raw['envelope'];
      if (msgId is! String || !_opaqueRe.hasMatch(msgId) || cursor is! String || !_opaqueRe.hasMatch(cursor) || envelope is! String) continue;
      try {
        out.add(RelayMessage(msgId, fromB64u(envelope)));
      } on FormatException {
        continue;
      }
    }
    return out;
  }

  /// Tells the relay which messages were stored or processed. It deletes them (spec 8.2).
  @override
  Future<void> ack(String inboxId, Uint8List signSk, List<String> msgIds) async {
    for (var start = 0; start < msgIds.length; start += 500) {
      final end = start + 500 < msgIds.length ? start + 500 : msgIds.length;
      final body = utf8Bytes(jsonEncode({'msg_ids': msgIds.sublist(start, end)}));
      final answer = await _request('POST', '/v1/inboxes/$inboxId/acks', body: body, signSk: signSk, contentType: 'application/json', discard: true);
      if (answer.status != 200 && answer.status != 204) throw _fail(answer);
    }
  }

  /// Fetches a pairing-code drop, or null if none is stored under this id.
  @override
  Future<Uint8List?> getDrop(String lookupId) async {
    final answer = await _request('GET', '/v1/drops/$lookupId', cap: _dropMaxBytes);
    if (answer.status == 404) return null;
    if (answer.status != 200) throw _fail(answer);
    return answer.body;
  }
}
