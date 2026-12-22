import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

import 'encoding.dart';

/// Issues and verifies `DPoP-Nonce` values with no server-side state: each
/// nonce carries its issue time under an HMAC-SHA256, so any process holding
/// the same secret can check it.
///
/// A nonce stays valid for [ttl] however often it is used; pair it with a
/// `DPoPReplayStore` to refuse a replayed proof.
class DPoPNonceIssuer {
  /// Creates an issuer over [secret], at least 32 bytes from a secure source.
  ///
  /// [ttl] must be positive. [clockSkew] allows for a sibling server whose
  /// clock is ahead. [clock] is for tests.
  DPoPNonceIssuer({
    required List<int> secret,
    this.ttl = const Duration(minutes: 5),
    this.clockSkew = const Duration(seconds: 5),
    DateTime Function()? clock,
  })  : _hmac = Hmac(sha256, _checked(secret)),
        _clock = clock ?? DateTime.now {
    if (ttl <= Duration.zero) {
      throw ArgumentError.value(ttl, 'ttl', 'must be positive');
    }
  }

  static const int _minSecretBytes = 32;
  static const int _randomBytes = 16;

  static List<int> _checked(List<int> secret) {
    if (secret.length < _minSecretBytes) {
      // The secret itself is kept out of the error.
      throw ArgumentError(
        'secret must be at least $_minSecretBytes bytes, got ${secret.length}',
      );
    }
    return List<int>.of(secret);
  }

  /// How long an issued nonce is accepted.
  final Duration ttl;

  /// How far in the future an issue time may be.
  final Duration clockSkew;

  final Hmac _hmac;
  final DateTime Function() _clock;
  final Random _random = Random.secure();

  static final RegExp _shape = RegExp(
    r'^(\d{1,11})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$',
  );

  /// A new nonce for the `DPoP-Nonce` response header.
  String issue() {
    final int seconds = _clock().millisecondsSinceEpoch ~/ 1000;
    final String random = base64UrlUnpadded(<int>[
      for (int i = 0; i < _randomBytes; i++) _random.nextInt(256),
    ]);
    return '$seconds.$random.${_mac('$seconds.$random')}';
  }

  /// Whether this secret issued [nonce] no longer than [ttl] before [now].
  bool verify(String nonce, {DateTime? now}) {
    final RegExpMatch? match = _shape.firstMatch(nonce);
    if (match == null) {
      return false;
    }
    final String expected = _mac('${match[1]}.${match[2]}');
    final String given = match[3]!;
    if (expected.length != given.length) {
      return false;
    }
    // Every character is compared, so timing does not reveal a prefix.
    int difference = 0;
    for (int i = 0; i < expected.length; i++) {
      difference |= expected.codeUnitAt(i) ^ given.codeUnitAt(i);
    }
    final Duration age = (now ?? _clock()).difference(
      DateTime.fromMillisecondsSinceEpoch(
        int.parse(match[1]!) * 1000,
        isUtc: true,
      ),
    );
    return difference == 0 && age <= ttl && age >= -clockSkew;
  }

  String _mac(String input) =>
      base64UrlUnpadded(_hmac.convert(utf8.encode('dpop-nonce.$input')).bytes);
}
