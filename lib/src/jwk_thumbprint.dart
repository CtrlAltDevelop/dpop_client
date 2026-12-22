import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'dpop_algorithm.dart';
import 'encoding.dart';

/// The RFC 7638 SHA-256 thumbprint of a P-256, P-384 or P-521 public JWK — the `jkt` an
/// authorization server binds a DPoP access token to.
///
/// Use it to learn a key's `jkt` before any proof exists, for a key held where
/// this package cannot read it (a WebCrypto `CryptoKey`, a platform keystore)
/// and so has no `DPoPKeyPair`. For a key pair, `DPoPKeyPair.thumbprint` is
/// the same value, computed once.
///
/// Only `kty`, `crv`, `x` and `y` take part, as RFC 7638 §3.2 requires; any
/// other member (`use`, `alg`, `kid`, `ext`, `key_ops`) is ignored.
///
/// Throws an [ArgumentError] if [publicJwk] is not an EC P-256, P-384 or P-521 key, lacks a
/// coordinate, or carries the private member `d` — a thumbprint of a JWK that
/// should never have left the keystore is a sign something is wrong upstream.
String dpopThumbprint(Map<String, String> publicJwk) {
  if (publicJwk.containsKey('d')) {
    throw ArgumentError.value(
      publicJwk.keys.toList(),
      'publicJwk',
      'carries the private member "d"; pass the public half only',
    );
  }
  if (publicJwk['kty'] != 'EC' ||
      DPoPAlgorithm.fromCurve(publicJwk['crv']) == null) {
    throw ArgumentError.value(
      publicJwk,
      'publicJwk',
      'must be an EC P-256, P-384 or P-521 key (kty EC, crv P-256, P-384 or '
          'P-521); this package signs DPoP proofs with ES256, ES384 and ES512 '
          'only',
    );
  }
  final String? x = publicJwk['x'];
  final String? y = publicJwk['y'];
  if (x == null || x.isEmpty || y == null || y.isEmpty) {
    throw ArgumentError.value(
      publicJwk,
      'publicJwk',
      'must carry both public coordinates, "x" and "y"',
    );
  }

  // RFC 7638 §3.3: only the required members, ordered lexicographically by
  // key, serialised without whitespace.
  final String canonical = jsonEncode(<String, String>{
    'crv': publicJwk['crv']!,
    'kty': 'EC',
    'x': x,
    'y': y,
  });
  return base64UrlUnpadded(sha256.convert(utf8.encode(canonical)).bytes);
}

/// [authorizationUrl] with the `dpop_jkt` parameter of RFC 9449 §10, which
/// binds the authorization code to the key with [thumbprint].
///
/// Other query parameters are kept, and an existing `dpop_jkt` is replaced.
/// Throws an [ArgumentError] if [thumbprint] is not a SHA-256 thumbprint.
Uri dpopAuthorizationUrl(Uri authorizationUrl, String thumbprint) {
  if (!_sha256Thumbprint.hasMatch(thumbprint)) {
    throw ArgumentError.value(
      thumbprint,
      'thumbprint',
      'must be a base64url SHA-256 JWK thumbprint',
    );
  }
  return authorizationUrl.replace(
    queryParameters: <String, dynamic>{
      ...authorizationUrl.queryParametersAll,
      'dpop_jkt': thumbprint,
    },
  );
}

final RegExp _sha256Thumbprint = RegExp(r'^[A-Za-z0-9_-]{43}$');
