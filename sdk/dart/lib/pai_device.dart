/// The Device profile of PAI Protocol 0.1: pairing with a person's home node,
/// the encrypted inbox, and the cache with its rules.
///
/// ```dart
/// final device = await PaiDevice.open(
///   storage: myStorage,
///   profile: const DeviceProfile(kind: 'device', deviceCategory: 'ai_wearable', maker: 'Example Rings', model: 'Ring 2', name: 'My ring'),
/// );
/// await device.pair([{'category': 'schedule.*', 'actions': ['read']}], invitation: scannedText);
///
/// final result = await device.sync();
/// for (final event in result.events) { /* act on each one; "purge" means delete from every copy you keep */ }
/// await device.handled(result.token);
///
/// final textForThePrompt = device.context();
/// ```
library;

export 'src/device.dart' show DeviceError, DeviceLimits, DeviceProfile, PaiDevice, SyncResult;
export 'src/protocol_data.dart' show protocolCommit, protocolNotice;
export 'src/relay.dart' show RelayApi, RelayClient, RelayError, RelayMessage, isPublicRelayHost, normalizeRelayUrl, parseDevMap;
export 'src/storage.dart' show DeviceStorage, FileStorage, MemoryStorage, StaleStateError;
