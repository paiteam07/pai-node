/// Where a device keeps its state.
library;

import 'dart:convert';
import 'dart:io';

/// Thrown by a storage when the state it is asked to save is not the next one
/// after what it holds: another instance has saved in between.
class StaleStateError implements Exception {
  @override
  String toString() => 'The stored state was changed by another instance.';
}

/// The state holds private keys: store it as you would store any credential.
abstract interface class DeviceStorage {
  Future<Map<String, dynamic>?> load();

  /// Stores the state.
  ///
  /// Must be durable when it completes: relay messages are acknowledged only
  /// after it. Must throw [StaleStateError] unless `state['rev']` is exactly
  /// one above the `rev` of what is stored (or nothing is stored yet). There
  /// is one live instance per stored state; this check is what keeps a second
  /// one, started by mistake, from writing an old cache back over a newer
  /// one. The state passed in is a copy and may be kept.
  Future<void> save(Map<String, dynamic> state);
}

Map<String, dynamic> _copy(Map<String, dynamic> state) => jsonDecode(jsonEncode(state)) as Map<String, dynamic>;

num _rev(Map<String, dynamic>? state) => (state?['rev'] as num?) ?? 0;

/// State in memory, for tests.
class MemoryStorage implements DeviceStorage {
  Map<String, dynamic>? _state;

  @override
  Future<Map<String, dynamic>?> load() async => _state == null ? null : _copy(_state!);

  @override
  Future<void> save(Map<String, dynamic> state) async {
    if (_state != null && _rev(state) != _rev(_state) + 1) throw StaleStateError();
    _state = _copy(state);
  }
}

/// Device state in one file, for trying things out, for command-line tools
/// and for small deployments. On a phone, prefer the platform's key store for
/// the keys; an app can implement [DeviceStorage] over whatever it uses.
///
/// A save is refused unless it is the next revision after what the file
/// holds. The check and the write happen under a lock on a file beside it, so
/// two processes that open the same file by mistake cannot both win. (The
/// lock is the operating system's, which holds it per process: use one
/// isolate per file.) Dart cannot force a folder to disk, so after a power
/// failure the newest save may be missing; the relay then still holds what
/// that save had acknowledged only if the failure came before the
/// acknowledgement. A product that needs more keeps the state in a database.
class FileStorage implements DeviceStorage {
  FileStorage(String path) : _file = File(path).absolute;
  final File _file;

  @override
  Future<Map<String, dynamic>?> load() async => _read();

  Map<String, dynamic>? _read() {
    if (!_file.existsSync()) return null;
    return jsonDecode(_file.readAsStringSync()) as Map<String, dynamic>;
  }

  @override
  Future<void> save(Map<String, dynamic> state) async {
    final folder = _file.parent;
    if (!folder.existsSync()) {
      folder.createSync(recursive: true);
      _private(folder.path, '700');
    }
    final text = jsonEncode(state);
    final lock = File('${_file.path}.lock').openSync(mode: FileMode.append);
    try {
      lock.lockSync(FileLock.blockingExclusive);
      // From here to the rename nothing waits, so nothing else in this isolate runs in between.
      final stored = _read();
      if (stored != null && _rev(state) != _rev(stored) + 1) throw StaleStateError();
      // Written beside the file, forced to disk, then moved into place: a crash never leaves half a
      // state, and the state is on disk before the relay is told its messages arrived.
      final temp = File('${_file.path}.$pid.tmp');
      final out = temp.openSync(mode: FileMode.write);
      try {
        _private(temp.path, '600');
        out
          ..writeStringSync(text)
          ..flushSync();
      } finally {
        out.closeSync();
      }
      temp.renameSync(_file.path);
    } finally {
      lock.closeSync();
    }
  }

  /// Makes a path readable by the owner of the process only, where the system has such a thing.
  static void _private(String path, String mode) {
    if (Platform.isWindows) return;
    try {
      Process.runSync('chmod', [mode, path]);
    } on Object {
      // Left as created.
    }
  }
}
