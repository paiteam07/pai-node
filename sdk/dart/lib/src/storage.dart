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

/// Device state in one file, for command-line tools, for trying things out
/// and for small deployments.
///
/// What it does and does not do:
///
/// - A save is refused unless it is the next revision after what the file
///   holds. The check and the write happen under a lock on a file beside it,
///   so two processes that open the same file by mistake cannot both win.
///   The lock is the operating system's, which holds it per process: use one
///   isolate per file. The TypeScript SDK's file storage locks in another
///   way, so a file is used by one SDK at a time.
/// - The state is written beside the old file, forced to disk, and moved into
///   place. Dart cannot force the folder to disk, so after a power failure
///   the newest save may be missing.
/// - It does not encrypt. On macOS and Linux the file is made readable by its
///   owner only, with the system's `chmod`. On a phone the file is as private
///   as the app's own folder, and no more: an app keeps the state encrypted,
///   with the key in the Keychain or the Android Keystore, in a
///   [DeviceStorage] of its own.
class FileStorage implements DeviceStorage {
  FileStorage(String path) : _file = File(path).absolute;
  final File _file;

  static const Duration _lockWait = Duration(seconds: 10);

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
      // Tried for a while, then given up: a process that hangs while it holds the lock must not hang this one for good.
      final started = DateTime.now();
      for (;;) {
        try {
          lock.lockSync(FileLock.exclusive);
          break;
        } on FileSystemException {
          if (DateTime.now().difference(started) > _lockWait) throw const FileSystemException('The device state file is locked by another process.');
          sleep(const Duration(milliseconds: 5));
        }
      }
      // From here to the rename nothing waits, so nothing else in this isolate runs in between.
      final stored = _read();
      if (stored != null && _rev(state) != _rev(stored) + 1) throw StaleStateError();
      // A process that died while saving left its half-written copy, keys included. Nobody else is writing now.
      final name = _file.uri.pathSegments.last;
      for (final entry in folder.listSync()) {
        final other = entry.uri.pathSegments.last;
        if (entry is File && other.startsWith('$name.') && other.endsWith('.tmp')) entry.deleteSync();
      }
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

  /// Makes a path readable by its owner only, on the systems that have `chmod` as a program.
  static void _private(String path, String mode) {
    if (!Platform.isMacOS && !Platform.isLinux) return;
    try {
      Process.runSync('chmod', [mode, path]);
    } on Object {
      // Left as created.
    }
  }
}
