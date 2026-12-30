import 'dart:convert';

import 'dpop_algorithm.dart';
import 'dpop_key_pair.dart';
import 'dpop_key_storage.dart';
import 'serial_queue.dart';

/// Called after a [DPoPKeyRotator] has generated and stored a key.
///
/// [previous] is the key that was replaced, or `null` for the very first key.
/// An access token is bound to the old key's thumbprint, so this is the place
/// to refresh or re-issue tokens for [next] — the new key is already stored
/// when this runs.
typedef DPoPRotationCallback = Future<void> Function(
    DPoPKeyPair? previous, DPoPKeyPair next);

/// Keeps one DPoP key in a [DPoPKeyStorage] and replaces it on a schedule.
///
/// A DPoP key is long-lived by design, and the longer one key signs, the more
/// a leak is worth. A rotator bounds that: [current] hands out the stored key
/// while it is younger than [maxAge] and generates, stores and returns a new
/// one when it is not. [rotate] does the same on demand — after sign-out, or
/// on a suspected leak.
///
/// ```dart
/// final rotator = DPoPKeyRotator(storage: SecureStorageKeys(storage));
///
/// Future<Response> send(Request request) async {
///   final client = DPoPClient(await rotator.current());
///   final proof = client.createProof(url: request.url, method: request.method);
///   // ...
/// }
/// ```
///
/// Rotation changes the key's thumbprint, which invalidates every access
/// token bound to the old one. Pass [onRotated] to refresh them, and compare
/// `keyPair.isBoundTo(token)` before using a token you kept across a rotation.
///
/// Calls are serialised, so two requests racing on first use share one key
/// rather than generating two. [onRotated] may call back into the rotator.
class DPoPKeyRotator {
  /// Creates a rotator over [storage].
  ///
  /// New keys use [algorithm]. [maxAge] must be positive. [clock] defaults to
  /// `DateTime.now` and is there for tests.
  DPoPKeyRotator({
    required this.storage,
    this.maxAge = const Duration(days: 30),
    this.algorithm = DPoPAlgorithm.es256,
    this.onRotated,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now {
    if (maxAge <= Duration.zero) {
      throw ArgumentError.value(maxAge, 'maxAge', 'must be positive');
    }
  }

  static const int _recordVersion = 1;

  /// The furthest from the epoch a `DateTime` can hold.
  static const int _maxEpochMilliseconds = 8640000000000000;

  /// Where the key is kept.
  final DPoPKeyStorage storage;

  /// How long a key may sign before [current] replaces it.
  final Duration maxAge;

  /// The algorithm new keys are generated for. A stored key keeps its own.
  final DPoPAlgorithm algorithm;

  /// Called after each key is generated and stored, or `null`.
  final DPoPRotationCallback? onRotated;

  final DateTime Function() _clock;

  DPoPKeyPair? _key;
  DateTime? _createdAt;
  String? _previousThumbprint;
  final SerialQueue _queue = SerialQueue();

  /// When the current key was generated, known once [current] or [rotate] has
  /// completed.
  DateTime? get createdAt => _createdAt;

  /// The thumbprint of the key the current one replaced, so a token bound to
  /// it can be recognised as stale. `null` for a first key.
  String? get previousThumbprint => _previousThumbprint;

  /// The key to sign with: the stored one if it is younger than [maxAge],
  /// otherwise a new one.
  ///
  /// Throws a [FormatException] if the stored record cannot be read. The
  /// record is left alone: replacing a key silently would orphan every token
  /// bound to it, so call [clear] if you decide that is what you want.
  /// Throws a [StateError] if [onRotated] called [clear]; if it rotated
  /// again, the newest key is returned.
  Future<DPoPKeyPair> current() => _queue.run(() async {
        await _load();
        final DPoPKeyPair? key = _key;
        final DateTime? created = _createdAt;
        if (key != null &&
            created != null &&
            _clock().difference(created) <= maxAge) {
          return key;
        }
        return _generate();
      });

  /// Replaces the key now, whatever its age.
  Future<DPoPKeyPair> rotate() => _queue.run(() async {
        await _load();
        return _generate();
      });

  /// Deletes the stored key and forgets the one in memory. The next
  /// [current] generates a fresh one.
  Future<void> clear() => _queue.run(() async {
        await storage.delete();
        _key = null;
        _createdAt = null;
        _previousThumbprint = null;
      });

  Future<void> _load() async {
    if (_key != null) {
      return;
    }
    final String? raw = await storage.read();
    if (raw == null) {
      return;
    }
    try {
      final Object? record = jsonDecode(raw);
      if (record is! Map<String, dynamic> || record['v'] != _recordVersion) {
        throw const FormatException('unknown record version');
      }
      final Object? jwk = record['jwk'];
      final Object? created = record['createdAt'];
      final Object? previous = record['previousThumbprint'];
      if (jwk is! Map<String, dynamic> ||
          created is! int ||
          created.abs() > _maxEpochMilliseconds ||
          (previous != null && previous is! String)) {
        throw const FormatException('record is missing members');
      }
      _key = DPoPKeyPair.fromPrivateJwk(jwk);
      _createdAt = DateTime.fromMillisecondsSinceEpoch(created, isUtc: true);
      _previousThumbprint = previous as String?;
    } on FormatException catch (error) {
      throw _unreadable(error.message);
    } on ArgumentError catch (error) {
      // A JWK whose public coordinates do not belong to its `d`.
      throw _unreadable('${error.message}');
    }
  }

  static FormatException _unreadable(String why) => FormatException(
        'The stored DPoP key could not be read: $why. Call clear() to discard '
        'it and start with a new key.',
      );

  Future<DPoPKeyPair> _generate() async {
    final DPoPKeyPair? previous = _key;
    final DPoPKeyPair next = DPoPKeyPair.generate(algorithm: algorithm);
    final DateTime created = _clock().toUtc();
    final String? previousThumbprint = previous?.thumbprint;
    await storage.write(
      jsonEncode(<String, Object?>{
        'v': _recordVersion,
        'jwk': next.privateJwk,
        'createdAt': created.millisecondsSinceEpoch,
        'previousThumbprint': previousThumbprint,
      }),
    );
    _key = next;
    _createdAt = created;
    _previousThumbprint = previousThumbprint;
    final DPoPRotationCallback? callback = onRotated;
    if (callback != null) {
      await _queue.reentrant(() => callback(previous, next));
    }
    // onRotated may have rotated again, replacing `next`, or cleared.
    final DPoPKeyPair? live = _key;
    if (live == null) {
      throw StateError('onRotated cleared the DPoP key it was called for.');
    }
    return live;
  }
}
