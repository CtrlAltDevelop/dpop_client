/// Where a [DPoPKeyRotator] keeps its key between launches.
///
/// Implement this over whatever your platform offers for secrets — the
/// Keychain, the Android Keystore, `flutter_secure_storage`, an encrypted
/// file — and hand it to the rotator. The package stores one opaque string
/// (a small JSON record holding the private JWK and the key's creation time),
/// so an implementation never has to understand it, only keep it.
///
/// ```dart
/// class SecureStorageKeys implements DPoPKeyStorage {
///   SecureStorageKeys(this._storage);
///   final FlutterSecureStorage _storage;
///   static const _name = 'dpop_key';
///
///   @override
///   Future<String?> read() => _storage.read(key: _name);
///   @override
///   Future<void> write(String value) => _storage.write(key: _name, value: value);
///   @override
///   Future<void> delete() => _storage.delete(key: _name);
/// }
/// ```
///
/// The value is a private key. Do not log it, and do not put it anywhere less
/// protected than the key itself would go.
abstract interface class DPoPKeyStorage {
  /// The stored value, or `null` if nothing has been written.
  Future<String?> read();

  /// Replaces the stored value with [value].
  Future<void> write(String value);

  /// Removes the stored value, if any.
  Future<void> delete();
}

/// A [DPoPKeyStorage] that lives in memory only, for tests and for sessions
/// whose key should not outlive the process.
class InMemoryDPoPKeyStorage implements DPoPKeyStorage {
  /// Creates an empty storage.
  InMemoryDPoPKeyStorage();

  String? _value;

  @override
  Future<String?> read() async => _value;

  @override
  Future<void> write(String value) async => _value = value;

  @override
  Future<void> delete() async => _value = null;
}

/// A [DPoPKeyStorage] made of three functions, so wiring up a secure store
/// takes no class of its own.
///
/// ```dart
/// final storage = CallbackDPoPKeyStorage(
///   read: () => secure.read(key: 'dpop_key'),
///   write: (value) => secure.write(key: 'dpop_key', value: value),
///   delete: () => secure.delete(key: 'dpop_key'),
/// );
/// ```
class CallbackDPoPKeyStorage implements DPoPKeyStorage {
  /// Creates a storage over the three functions.
  const CallbackDPoPKeyStorage({
    required Future<String?> Function() read,
    required Future<void> Function(String value) write,
    required Future<void> Function() delete,
  })  : _read = read,
        _write = write,
        _delete = delete;

  final Future<String?> Function() _read;
  final Future<void> Function(String value) _write;
  final Future<void> Function() _delete;

  @override
  Future<String?> read() => _read();

  @override
  Future<void> write(String value) => _write(value);

  @override
  Future<void> delete() => _delete();
}
