import 'dpop_algorithm.dart';
import 'dpop_key_pair.dart';
import 'dpop_key_rotator.dart';
import 'dpop_key_storage.dart';

/// Keeps a separate rotating key for each authorization server, so two issuers
/// cannot correlate a client by its thumbprint.
///
/// ```dart
/// final keys = DPoPIssuerKeys(
///   storageFor: (issuer) => SecureStorageKeys(storage, name: 'dpop:$issuer'),
/// );
/// final keyPair = await keys.forIssuer('https://auth.example.com').current();
/// ```
class DPoPIssuerKeys {
  /// Creates the set. [storageFor] must give every issuer its own slot; two
  /// issuers sharing one would overwrite each other's key. The other
  /// parameters are those of [DPoPKeyRotator].
  DPoPIssuerKeys({
    required this.storageFor,
    this.maxAge = const Duration(days: 30),
    this.algorithm = DPoPAlgorithm.es256,
    this.onRotated,
    this.clock,
  }) {
    if (maxAge <= Duration.zero) {
      throw ArgumentError.value(maxAge, 'maxAge', 'must be positive');
    }
  }

  /// The storage of one issuer's key.
  final DPoPKeyStorage Function(String issuer) storageFor;

  /// How long a key may sign before it is replaced.
  final Duration maxAge;

  /// The algorithm new keys are generated for.
  final DPoPAlgorithm algorithm;

  /// Called after a key is generated and stored for an issuer, or `null`.
  final Future<void> Function(
    String issuer,
    DPoPKeyPair? previous,
    DPoPKeyPair next,
  )? onRotated;

  /// The clock keys are aged by, `DateTime.now` when `null`.
  final DateTime Function()? clock;

  final Map<String, DPoPKeyRotator> _rotators = <String, DPoPKeyRotator>{};

  /// The issuers [forIssuer] has been asked for by this instance.
  Iterable<String> get issuers => List<String>.unmodifiable(_rotators.keys);

  /// Deletes the key of every issuer in [issuers] and in [also], for sign-out.
  ///
  /// This instance only knows the issuers asked for since it was built, so
  /// name in [also] any others that may have a stored key. Every delete is
  /// attempted; the first failure is then thrown.
  Future<void> clearAll({Iterable<String> also = const <String>[]}) =>
      Future.wait<void>(<Future<void>>[
        for (final String issuer in <String>{..._rotators.keys, ...also})
          // async, so a throwing storageFor cannot skip the other deletes.
          Future<void>(() => forIssuer(issuer).clear()),
      ]);

  /// The rotator of [issuer], the same instance on every call.
  ///
  /// [issuer] is compared as written, so pass the `issuer` value of the
  /// server's metadata. Throws an [ArgumentError] if it is empty.
  DPoPKeyRotator forIssuer(String issuer) {
    if (issuer.isEmpty) {
      throw ArgumentError.value(issuer, 'issuer', 'must not be empty');
    }
    final callback = onRotated;
    return _rotators.putIfAbsent(
      issuer,
      () => DPoPKeyRotator(
        storage: storageFor(issuer),
        maxAge: maxAge,
        algorithm: algorithm,
        clock: clock,
        onRotated: callback == null
            ? null
            : (DPoPKeyPair? previous, DPoPKeyPair next) =>
                callback(issuer, previous, next),
      ),
    );
  }
}
