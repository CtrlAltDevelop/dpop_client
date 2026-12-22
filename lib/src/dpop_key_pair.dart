import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/ecc/api.dart';

import 'dpop_algorithm.dart';
import 'dpop_signer.dart';
import 'ec_keys.dart';
import 'encoding.dart';
import 'jwk_thumbprint.dart';
import 'jws_signature.dart';

/// An ES256, ES384 or ES512 key pair used to sign DPoP proofs.
///
/// Generate one per installation with [DPoPKeyPair.generate], persist
/// [privateKeyPem], and restore it on the next launch with
/// [DPoPKeyPair.fromPrivateKeyPem]. The public half is derived from the
/// private scalar, so only the one PEM needs storing.
///
/// RFC 9449 does not mandate an algorithm. ES256 over P-256 is what
/// authorization servers implement in practice and is the default; pass
/// `algorithm: DPoPAlgorithm.es384` to [DPoPKeyPair.generate] for P-384 where a
/// server asks for it. Those are the two pairings this package supports.
///
/// The private key is the client's proof of identity for every token bound to
/// it: keep it in the platform keystore, not in plain preferences, and
/// generate a fresh pair when the user signs out.
///
/// Every derived value — the PEMs, the [jwk] and the [thumbprint] — is
/// computed once and cached, so holding one instance for the session is much
/// cheaper than rebuilding it per request.
///
/// A key pair is also a [DPoPSigner], so `DPoPSignerClient` accepts one and a
/// single code path can serve in-process and keystore-held keys alike.
class DPoPKeyPair implements DPoPSigner {
  /// Wraps an already-constructed key pair.
  ///
  /// Both halves must belong to the same curve, P-256, P-384 or P-521. Prefer [generate],
  /// [fromPrivateKeyPem] or [fromPem] unless the keys came from somewhere
  /// this package cannot read.
  ///
  /// Throws an [ArgumentError] if either half is on another curve, or the two
  /// halves are on different ones, which would otherwise be published under
  /// the wrong `crv` and fail at the server as a bad signature.
  DPoPKeyPair({required this.privateKey, required this.publicKey})
      : algorithm = _algorithmOfPair(privateKey, publicKey);

  /// Generates a fresh key pair from the platform's secure entropy: P-256 by
  /// default, P-384 with `algorithm: DPoPAlgorithm.es384`.
  factory DPoPKeyPair.generate({
    DPoPAlgorithm algorithm = DPoPAlgorithm.es256,
  }) {
    final AsymmetricKeyPair<ECPublicKey, ECPrivateKey> pair = generateKeyPair(
      algorithm,
    );
    return DPoPKeyPair(privateKey: pair.privateKey, publicKey: pair.publicKey);
  }

  /// Restores a key pair from a stored private key PEM, deriving the public
  /// half from it.
  ///
  /// Accepts both the SEC 1 `EC PRIVATE KEY` form this package emits and the
  /// PKCS#8 `PRIVATE KEY` form other tooling tends to produce. This is the
  /// counterpart to persisting [privateKeyPem].
  ///
  /// Throws a [FormatException] if [pem] is not a readable P-256 private key.
  factory DPoPKeyPair.fromPrivateKeyPem(String pem) {
    final ECPrivateKey privateKey = decodeEcPrivateKeyFromPem(pem);
    final ECDomainParameters parameters = privateKey.parameters!;
    return DPoPKeyPair(
      privateKey: privateKey,
      publicKey: ECPublicKey(parameters.G * privateKey.d!, parameters),
    );
  }

  /// Restores a key pair from a stored private and public key PEM pair.
  ///
  /// Use this only when the public key came from elsewhere; otherwise
  /// [fromPrivateKeyPem] derives it and halves what has to be stored.
  ///
  /// Throws a [FormatException] if either PEM is unreadable, or an
  /// [ArgumentError] if the two halves do not belong together — a mismatch
  /// otherwise yields proofs whose embedded JWK cannot verify their own
  /// signature, which a server reports only as a flat rejection.
  factory DPoPKeyPair.fromPem({
    required String privateKeyPem,
    required String publicKeyPem,
  }) {
    final ECPrivateKey privateKey = decodeEcPrivateKeyFromPem(privateKeyPem);
    final ECPublicKey publicKey = decodeEcPublicKeyFromPem(publicKeyPem);
    final ECDomainParameters parameters = privateKey.parameters!;
    if ((parameters.G * privateKey.d!) != publicKey.Q) {
      throw ArgumentError(
        'The public key PEM does not match the private key PEM. Proofs '
        'signed with this pair would publish a JWK that cannot verify them.',
      );
    }
    return DPoPKeyPair(privateKey: privateKey, publicKey: publicKey);
  }

  /// Restores a key pair from a private JWK, the form
  /// [RFC 7518 §6.2.2](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.2)
  /// gives an EC private key.
  ///
  /// This is what `crypto.subtle.exportKey('jwk', …)` produces in a browser,
  /// what a JOSE library in another language hands you, and the easier of the
  /// two shapes to keep in storage that holds JSON. The counterpart to
  /// persisting [privateJwk]; [fromPrivateKeyPem] is the same thing for a PEM.
  ///
  /// Only `kty`, `crv`, `d`, `x` and `y` are read. Anything else a key export
  /// carries — `ext`, `key_ops`, `kid`, `use`, `alg` — is ignored, so an
  /// exported WebCrypto key can be passed through as it arrives.
  ///
  /// `x` and `y` are optional, since the public half is derived from `d`
  /// either way. When they are there they are **checked**: a JWK whose
  /// coordinates do not belong to its `d` is refused rather than used to
  /// publish a key that cannot verify its own signatures.
  ///
  /// Throws a [FormatException] if [jwk] is not a readable P-256 private key
  /// — a missing or unparseable `d`, a scalar out of range, another curve —
  /// and an [ArgumentError] if `x` or `y` contradicts `d`.
  factory DPoPKeyPair.fromPrivateJwk(Map<String, Object?> jwk) {
    final String kty = _member(jwk, 'kty') ?? '';
    final String crv = _member(jwk, 'crv') ?? '';
    final DPoPAlgorithm? algorithm = DPoPAlgorithm.fromCurve(crv);
    if (kty != 'EC' || algorithm == null) {
      throw FormatException(
        'JWK is kty "$kty", crv "$crv"; this package signs DPoP proofs with '
        'ES256 over P-256, ES384 over P-384 or ES512 over P-521 only.',
      );
    }

    final String? d = _member(jwk, 'd');
    if (d == null || d.isEmpty) {
      throw const FormatException(
        'JWK carries no "d" member, so it is a public key. Pass the private '
        'half, or use dpopThumbprint for a public one.',
      );
    }

    final ECDomainParameters parameters = domainFor(algorithm);
    final BigInt scalar = _os2ipBase64Url(d, 'd', algorithm.coordinateBytes);
    if (scalar == BigInt.zero || scalar >= parameters.n) {
      throw FormatException(
        'JWK "d" is out of range for $crv; it must be a scalar in [1, n).',
      );
    }

    // The generator times a scalar in [1, n) is never the point at
    // infinity, so the null `pointycastle` allows for cannot arrive.
    final ECPoint derived = (parameters.G * scalar)!;
    final String? x = _member(jwk, 'x');
    final String? y = _member(jwk, 'y');
    bool contradicts(String name, String? value, BigInt expected) =>
        value != null &&
        _os2ipBase64Url(value, name, algorithm.coordinateBytes) != expected;
    if (contradicts('x', x, derived.x!.toBigInteger()!) ||
        contradicts('y', y, derived.y!.toBigInteger()!)) {
      throw ArgumentError.value(
        <String>['x', 'y'],
        'jwk',
        'coordinates do not belong to the private scalar "d". Proofs signed '
            'with this pair would publish a key that cannot verify them.',
      );
    }

    return DPoPKeyPair(
      privateKey: ECPrivateKey(scalar, parameters),
      publicKey: ECPublicKey(derived, parameters),
    );
  }

  /// A JWK member as a string, or `null` when it is absent.
  ///
  /// Throws a [FormatException] for a member that is present but not a
  /// string, which is what a JWK decoded from JSON with the wrong shape
  /// gives — a number for `kty`, a nested object for `d`.
  static String? _member(Map<String, Object?> jwk, String name) {
    final Object? value = jwk[name];
    if (value == null) {
      return null;
    }
    if (value is! String) {
      throw FormatException('JWK member "$name" is not a string.');
    }
    return value;
  }

  /// A base64url JWK field as the integer it encodes.
  ///
  /// JOSE writes these fixed-width — 32 octets on P-256, 48 on P-384 — and this package
  /// does too, but a shorter one from a minimal-length encoder is read all
  /// the same. Padding is optional, as it is throughout JOSE.
  static BigInt _os2ipBase64Url(String value, String name, int width) {
    final Uint8List octets;
    try {
      octets = base64Url.decode(base64Url.normalize(value));
    } on FormatException catch (error) {
      throw FormatException(
        'JWK member "$name" is not base64url: '
        '${error.message}',
      );
    }
    if (octets.isEmpty || octets.length > width) {
      throw FormatException(
        'JWK member "$name" is ${octets.length} octets; a field element on '
        'this curve is at most $width.',
      );
    }
    return os2ip(octets);
  }

  /// Which algorithm this key signs with, fixed by its curve.
  final DPoPAlgorithm algorithm;

  /// The signing half. Never leaves the device.
  final ECPrivateKey privateKey;

  /// The verifying half, published inside every proof's JWT header as a JWK.
  final ECPublicKey publicKey;

  /// The private key in SEC 1 PEM form, for persisting to secure storage.
  late final String privateKeyPem = encodeEcPrivateKeyToPem(privateKey);

  /// The private key in PKCS#8 `PRIVATE KEY` PEM form, which Java, Go and
  /// WebCrypto tooling expects. As secret as [privateKeyPem].
  late final String privateKeyPkcs8Pem = encodeEcPrivateKeyToPkcs8Pem(
    privateKey,
  );

  /// The public key in SPKI PEM form.
  late final String publicKeyPem = encodeEcPublicKeyToPem(publicKey);

  /// The public key as a JWK, the form that travels in a proof's JWT header.
  ///
  /// Contains only public parameters: `kty`, `crv`, `x`, `y`, plus the `use`
  /// and `alg` hints. Safe to log. The map is unmodifiable, since it is shared
  /// by every proof this key signs.
  late final Map<String, String> jwk = _buildJwk();

  /// The **whole key pair** as a JWK, private scalar included — the form
  /// RFC 7518 §6.2.2 gives an EC private key, and the counterpart to
  /// [fromPrivateJwk].
  ///
  /// This is [jwk] plus `d`, so it is a drop-in for storage that holds JSON
  /// rather than PEM, and it imports straight into `crypto.subtle.importKey`
  /// or a JOSE library elsewhere. Like [privateKeyPem], it belongs in the
  /// platform keystore and nowhere else: never log it, never put it in a
  /// header, and never hand it to [dpopThumbprint], which refuses a JWK
  /// carrying `d` precisely because a private key reaching that code is a
  /// sign something upstream went wrong.
  ///
  /// [jwk] — no `d` — is the one that is safe to publish, and the one every
  /// proof carries.
  late final Map<String, String> privateJwk = Map<String, String>.unmodifiable(
    <String, String>{
      ...jwk,
      'd': base64UrlUnpadded(i2osp(privateKey.d!, algorithm.coordinateBytes)),
    },
  );

  /// The public key's JWK as a compact JSON string.
  ///
  /// Some gateways want the JWK in a header of its own alongside the proof,
  /// even though the proof already carries it. This is that value.
  late final String jwkJson = jsonEncode(jwk);

  /// The key's SHA-256 JWK thumbprint, per
  /// [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638).
  ///
  /// This is the `jkt` an authorization server records against a DPoP-bound
  /// access token. Compare it against the `cnf.jkt` claim of a token you have
  /// been issued to confirm the token is bound to *this* key — after
  /// restoring a key from storage, say, or after a refresh.
  late final String thumbprint = dpopThumbprint(jwk);

  /// The public key as a JWK, as [DPoPSigner] requires. The same map as [jwk].
  @override
  Map<String, String> get publicJwk => jwk;

  /// Signs [message] in process, as [DPoPSigner] requires, returning the
  /// `r || s` form: 64 bytes for ES256, 96 for ES384, 132 for ES512. Completes at once; `DPoPClient` is the
  /// synchronous way to sign proofs with this key.
  @override
  Future<Uint8List> sign(Uint8List message) async =>
      signJws(privateKey, message);

  /// Whether [accessToken] is bound to this key, judged by the `cnf.jkt` claim
  /// of a JWT access token.
  ///
  /// Returns `true` when the token's `cnf.jkt` equals [thumbprint], `false`
  /// when it names a different key — typically after the key was regenerated
  /// but an old token was kept — and `null` when the token carries no readable
  /// `cnf.jkt`, as an opaque token does. Ask the authorization server's
  /// introspection endpoint for those.
  ///
  /// The token is **not verified**: this is a cheap local check for a stale
  /// key, not a trust decision.
  bool? isBoundTo(String accessToken) {
    final List<String> parts = accessToken.split('.');
    if (parts.length != 3) {
      return null;
    }
    try {
      final Object? claims = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );
      final Object? cnf = claims is Map<String, dynamic> ? claims['cnf'] : null;
      final Object? jkt = cnf is Map<String, dynamic> ? cnf['jkt'] : null;
      return jkt is String ? jkt == thumbprint : null;
    } on FormatException {
      return null;
    }
  }

  Map<String, String> _buildJwk() {
    final ECPoint? q = publicKey.Q;
    if (q == null) {
      throw StateError('EC public key has no point; it cannot be published.');
    }
    final int width = algorithm.coordinateBytes;
    return Map<String, String>.unmodifiable(<String, String>{
      'kty': 'EC',
      'crv': algorithm.curve,
      'x': base64UrlUnpadded(i2osp(q.x!.toBigInteger()!, width)),
      'y': base64UrlUnpadded(i2osp(q.y!.toBigInteger()!, width)),
      'use': 'sig',
      'alg': algorithm.jwa,
    });
  }

  static DPoPAlgorithm _algorithmOfPair(
    ECPrivateKey privateKey,
    ECPublicKey publicKey,
  ) {
    final DPoPAlgorithm? priv = algorithmOf(privateKey.parameters);
    if (priv == null) {
      throw ArgumentError.value(
        privateKey,
        'privateKey',
        'must be a P-256, P-384 or P-521 key; this package signs DPoP proofs with '
            'ES256, ES384 and ES512 only',
      );
    }
    final DPoPAlgorithm? pub = algorithmOf(publicKey.parameters);
    if (pub != priv) {
      throw ArgumentError.value(
        publicKey,
        'publicKey',
        pub == null
            ? 'must be a P-256, P-384 or P-521 key; this package signs DPoP proofs '
                'with ES256, ES384 and ES512 only'
            : 'is on ${pub.curve} but the private key is on ${priv.curve}',
      );
    }
    return priv;
  }
}
