// One of several writers started by storage_test.dart. Each line on standard
// input is "<revision> <time in ms>": at that moment the process tries to save
// that revision to the file it was given, and answers "won" or "stale".
import 'dart:convert';
import 'dart:io';

import 'package:pai_device/src/storage.dart';

Future<void> main(List<String> args) async {
  final path = args[0];
  final name = args[1];
  stdout.writeln('ready');
  await for (final line in stdin.transform(utf8.decoder).transform(const LineSplitter())) {
    final parts = line.split(' ');
    final rev = int.parse(parts[0]);
    final at = int.parse(parts[1]);
    // Spinning, not sleeping: all writers should reach the save within the same fraction of a millisecond.
    while (DateTime.now().millisecondsSinceEpoch < at) {}
    try {
      await FileStorage(path).save({'rev': rev, 'by': name});
      stdout.writeln('won');
    } on StaleStateError {
      stdout.writeln('stale');
    } on Object catch (error) {
      stdout.writeln('error $error');
    }
  }
}
