// Started by relay_test.dart with proxy variables in its environment: fetches
// once from the relay on the given loopback port and says how it went.
import 'dart:io';

import 'package:pai_device/src/crypto.dart';
import 'package:pai_device/src/relay.dart';

Future<void> main(List<String> args) async {
  await ensureCrypto();
  const url = 'https://relay.pai.test';
  final client = RelayClient(url, devMap: {url: 'http://127.0.0.1:${args[0]}'}, timeout: const Duration(seconds: 5));
  try {
    final messages = await client.fetchMessages('ibx_${'0' * 26}', newSigningKey().secretKey);
    stdout.writeln('fetched ${messages.length}');
  } on RelayError catch (error) {
    stdout.writeln('failed ${error.status}');
  }
}
