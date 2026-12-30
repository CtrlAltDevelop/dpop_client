import 'dart:convert';

import 'package:uuid/uuid.dart';

import 'dpop_key_storage.dart';
import 'dpop_signer.dart';
import 'jwk_thumbprint.dart';
import 'serial_queue.dart';

/// The platform keystore behind a [DPoPSignerRotator]: keys are made, found
/// and destroyed by id, and their private halves never reach Dart.
abstract interface class DPoPSignerProvider {
  /// Creates a key under [keyId] and returns its signer.
  Future<DPoPSigner> generate(String keyId);

  /// The signer of the key under [keyId], or `null` if the keystore has none.
  Future<DPoPSigner?> load(String keyId);

  /// Destroys the key under [keyId], if there is one.
  Future<void> delete(String keyId);
}

/// Called after a [DPoPSignerRotator] has generated and recorded a key.
///
/// [previous] is `null` for the first key. It can still sign until this
/// callback completes, and is deleted afterwards.
typedef DPoPSignerRotationCallback = Future<void> Function(
    DPoPSigner? previous, DPoPSigner next);

/// What `DPoPKeyRotator` is to an in-memory key, for one that cannot be
/// exported: the storage holds only its id and creation time.
///
/// ```dart
/// final rotator = DPoPSignerRotator(
///   storage: preferencesStorage,
///   provider: KeystoreSigners(),
/// );
/// final client = DPoPSignerClient(await rotator.current());
/// ```
class DPoPSignerRotator {
  /// Creates a rotator. [maxAge] must be positive; [clock] is for tests.
  DPoPSignerRotator({
    required this.storage,
    required this.provider,
    this.maxAge = const Duration(days: 30),
    this.onRotated,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now {
    if (maxAge <= Duration.zero) {
      throw ArgumentError.value(maxAge, 'maxAge', 'must be positive');
    }
  }

  static const int _recordVersion = 1;

  /// Where the key's id is kept. Nothing secret is written to it.
  final DPoPKeyStorage storage;

  /// The keystore holding the keys.
  final DPoPSignerProvider provider;

  /// How long a key may sign before [current] replaces it.
  final Duration maxAge;

  /// Called after each key is generated and recorded, or `null`.
  final DPoPSignerRotationCallback? onRotated;

  final DateTime Function() _clock;
  final SerialQueue _queue = SerialQueue();

  DPoPSigner? _signer;
  String? _keyId;
  DateTime? _createdAt;
  String? _previousThumbprint;

  /// When the current key was generated.
  DateTime? get createdAt => _createdAt;

  /// The thumbprint of the key the current one replaced, or `null`.
  String? get previousThumbprint => _previousThumbprint;

  /// The signer to use: the recorded one while it is younger than [maxAge],
  /// otherwise a new one.
  ///
  /// Throws a [FormatException] for an unreadable record, and a [StateError]
  /// if the keystore no longer has the recorded key. Neither is replaced
  /// silently; call [clear] to start over.
  /// Also throws a [StateError] if [onRotated] called [clear]; if it rotated
  /// again, the newest signer is returned.
  Future<DPoPSigner> current() => _queue.run(() async {
        await _load();
        final DPoPSigner? signer = _signer;
        final DateTime? created = _createdAt;
        if (signer != null &&
            created != null &&
            _clock().difference(created) <= maxAge) {
          return signer;
        }
        return _generate();
      });

  /// Replaces the key now, whatever its age.
  Future<DPoPSigner> rotate() => _queue.run(() async {
        await _load();
        return _generate();
      });

  /// Destroys the recorded key and forgets it.
  Future<void> clear() => _queue.run(() async {
        String? keyId = _keyId;
        if (keyId == null) {
          try {
            keyId = (await _read())?.keyId;
          } on FormatException {
            // An unreadable record names no key; dropping it is all there is.
          }
        }
        if (keyId != null) {
          await provider.delete(keyId);
        }
        await storage.delete();
        _signer = null;
        _keyId = null;
        _createdAt = null;
        _previousThumbprint = null;
      });

  Future<({String keyId, DateTime createdAt, String? previous})?>
      _read() async {
    final String? raw = await storage.read();
    if (raw == null) {
      return null;
    }
    final Object? record = jsonDecode(raw);
    if (record is Map<String, dynamic> && record['v'] == _recordVersion) {
      final Object? keyId = record['keyId'];
      final Object? created = record['createdAt'];
      final Object? previous = record['previousThumbprint'];
      if (keyId is String &&
          created is int &&
          created >= -8640000000000000 &&
          created <= 8640000000000000 &&
          previous is String?) {
        return (
          keyId: keyId,
          createdAt: DateTime.fromMillisecondsSinceEpoch(created, isUtc: true),
          previous: previous,
        );
      }
    }
    throw const FormatException(
      'The stored DPoP key record could not be read. Call clear() to discard '
      'it and start with a new key.',
    );
  }

  Future<void> _load() async {
    if (_signer != null) {
      return;
    }
    final record = await _read();
    if (record == null) {
      return;
    }
    final DPoPSigner? signer = await provider.load(record.keyId);
    if (signer == null) {
      throw StateError(
        'The keystore no longer holds the recorded DPoP key. Call clear() to '
        'start with a new one.',
      );
    }
    _signer = signer;
    _keyId = record.keyId;
    _createdAt = record.createdAt;
    _previousThumbprint = record.previous;
  }

  Future<DPoPSigner> _generate() async {
    final DPoPSigner? previous = _signer;
    final String? previousId = _keyId;
    final String? previousThumbprint =
        previous == null ? null : dpopThumbprint(previous.publicJwk);
    final String keyId = const Uuid().v4();
    final DateTime created = _clock().toUtc();
    final DPoPSigner next;
    try {
      next = await provider.generate(keyId);
      // Refuses an unusable key before it replaces a working one.
      dpopThumbprint(next.publicJwk);
      await storage.write(
        jsonEncode(<String, Object?>{
          'v': _recordVersion,
          'keyId': keyId,
          'createdAt': created.millisecondsSinceEpoch,
          'previousThumbprint': previousThumbprint,
        }),
      );
    } on Object catch (error, stack) {
      try {
        await provider.delete(keyId);
      } on Object {
        // Why the key could not be used matters more than why the cleanup
        // after it failed.
      }
      Error.throwWithStackTrace(error, stack);
    }
    _signer = next;
    _keyId = keyId;
    _createdAt = created;
    _previousThumbprint = previousThumbprint;
    try {
      final DPoPSignerRotationCallback? callback = onRotated;
      if (callback != null) {
        await _queue.reentrant(() => callback(previous, next));
      }
    } finally {
      // Nothing records the old id any more, so keeping it would orphan it.
      if (previousId != null) {
        await provider.delete(previousId);
      }
    }
    // onRotated may have rotated again, destroying `next`, or cleared.
    final DPoPSigner? live = _signer;
    if (live == null) {
      throw StateError('onRotated cleared the DPoP key it was called for.');
    }
    return live;
  }
}
