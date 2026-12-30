import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:pointycastle/ecc/api.dart';

import 'dpop_algorithm.dart';
import 'dpop_nonce_issuer.dart';
import 'dpop_replay_store.dart';
import 'ec_keys.dart';
import 'encoding.dart';
import 'jwk_thumbprint.dart';
import 'jws_signature.dart';
import 'unsigned_proof.dart';

/// One reason [validateDPoPProof] refused a proof.
enum DPoPProofProblem {
  /// Not three base64url segments of which the first two are JSON objects,
  /// or a header with `crit`: no critical extension is understood here.
  malformed('not a well-formed JWT'),

  /// The header's `typ` is not `dpop+jwt`.
  badType('header typ is not dpop+jwt'),

  /// The header's `alg` is none of the algorithms this package supports —
  /// which rules out `none` and every symmetric algorithm.
  unsupportedAlgorithm('header alg is not ES256, ES384 or ES512'),

  /// The header's `jwk` is missing, is not an EC public key on the curve the
  /// `alg` names, carries the private member `d`, or is off the curve.
  badJwk('header jwk is not a valid public key for its alg'),

  /// The signature is the wrong length or does not verify under the `jwk`.
  badSignature('signature does not verify'),

  /// A required claim (`htm`, `htu`, `iat`, `jti`) is missing or mistyped.
  missingClaim('a required claim is missing or has the wrong type'),

  /// `htm` is not the request's method.
  methodMismatch('htm does not match the request method'),

  /// `htu` is not the request's URI without query and fragment.
  urlMismatch('htu does not match the request URI'),

  /// `iat` is older than the allowed age.
  expired('iat is too old'),

  /// `iat` is further in the future than the allowed clock skew.
  notYetValid('iat is in the future'),

  /// The `jti` was already seen.
  replayed('jti was already used'),

  /// `ath` is absent or is not the hash of the access token.
  tokenMismatch('ath does not match the access token'),

  /// `nonce` is absent or is not the expected one.
  nonceMismatch('nonce does not match the expected one'),

  /// The proof's key is not the one required: its thumbprint differs from
  /// `expectedJkt`, or from the access token's `cnf.jkt` under
  /// `requireTokenBinding` (including a token with no readable `cnf.jkt`).
  keyMismatch('proof key does not match the expected key thumbprint');

  const DPoPProofProblem(this.description);

  /// A short human-readable sentence.
  final String description;
}

/// The outcome of [validateDPoPProof].
class DPoPProofValidation {
  /// Creates a result. Built by [validateDPoPProof]; there is rarely a reason
  /// to construct one.
  const DPoPProofValidation({
    required this.problems,
    this.header = const <String, Object?>{},
    this.claims = const <String, Object?>{},
    this.algorithm,
    this.thumbprint,
  });

  /// Everything wrong with the proof, in the order found. Empty when valid.
  final List<DPoPProofProblem> problems;

  /// The decoded JWT header, as far as it could be read.
  final Map<String, Object?> header;

  /// The decoded claims, as far as they could be read.
  final Map<String, Object?> claims;

  /// The algorithm in the header, or `null` if it is not a supported one.
  final DPoPAlgorithm? algorithm;

  /// The RFC 7638 thumbprint of the proof's `jwk` — what an access token's
  /// `cnf.jkt` is compared to — or `null` if the key was unusable.
  final String? thumbprint;

  /// Whether the proof passed every check.
  bool get isValid => problems.isEmpty;

  @override
  String toString() => isValid
      ? 'DPoPProofValidation(valid)'
      : 'DPoPProofValidation(${problems.map((DPoPProofProblem p) => p.description).join('; ')})';
}

/// Checks a DPoP proof the way a resource or authorization server does,
/// following RFC 9449 §4.3, so a test can assert that what `DPoPClient` signs
/// is what a server accepts.
///
/// [method] and [url] are the request the proof arrived on; [url] is reduced
/// to its `htu` the way `DPoPClient.createProof` reduces it, so pass it as
/// the server sees it. Give [accessToken] to require a matching `ath`, and
/// [nonce] to require that nonce.
///
/// Give [expectedJkt] to require the proof's key to have that RFC 7638
/// thumbprint. Set [requireTokenBinding] to require [accessToken] to be a JWT
/// whose `cnf.jkt` is the proof's key (RFC 9449 §6); it fails closed, so an
/// opaque token, a missing [accessToken] or an unreadable `cnf.jkt` is a
/// [DPoPProofProblem.keyMismatch]. The token is not otherwise verified.
///
/// `iat` must be no older than [maxAge] and no more than [clockSkew] ahead of
/// [now] (default: the current time). Pass [seenJtis] to reject a replayed
/// `jti`: a proof that otherwise passes has its `jti` added to the set, so
/// the same set can be handed to every call.
///
/// Pass a [replayStore] to reject replays without the unbounded growth of
/// [seenJtis]: a proof that otherwise passes is recorded until it would be
/// [DPoPProofProblem.expired] anyway. Pass a [nonceIssuer] to require a nonce
/// that issuer made and that has not expired.
///
/// This is a **verification aid, not a hardened server library**: it has no
/// policy beyond the parameters. [DPoPReplayStore] is synchronous, so a server
/// running more than one process should use `validateDPoPProofAsync` with a
/// shared `DPoPAsyncReplayStore`.
///
/// Pass [allowedAlgorithms] to accept only the algorithms you advertise; any
/// other is a [DPoPProofProblem.unsupportedAlgorithm].
///
/// Never throws for bad input; every failure is a [DPoPProofProblem].
DPoPProofValidation validateDPoPProof(
  String proof, {
  required String method,
  required Uri url,
  String? accessToken,
  String? nonce,
  DateTime? now,
  Duration maxAge = const Duration(seconds: 60),
  Duration clockSkew = const Duration(seconds: 5),
  Set<String>? seenJtis,
  String? expectedJkt,
  bool requireTokenBinding = false,
  DPoPReplayStore? replayStore,
  DPoPNonceIssuer? nonceIssuer,
  Set<DPoPAlgorithm>? allowedAlgorithms,
}) {
  final DateTime moment = now ?? DateTime.now();
  final List<String> segments = proof.split('.');
  final Map<String, Object?>? header =
      segments.length == 3 ? _decodeObject(segments[0]) : null;
  final Map<String, Object?>? claims =
      header == null ? null : _decodeObject(segments[1]);
  if (header == null || claims == null) {
    return const DPoPProofValidation(
      problems: <DPoPProofProblem>[DPoPProofProblem.malformed],
    );
  }

  final List<DPoPProofProblem> problems = <DPoPProofProblem>[];

  // RFC 7515 4.1.11: reject a critical extension we do not understand.
  if (header.containsKey('crit')) {
    problems.add(DPoPProofProblem.malformed);
  }

  if (header['typ'] != 'dpop+jwt') {
    problems.add(DPoPProofProblem.badType);
  }

  final DPoPAlgorithm? algorithm = DPoPAlgorithm.fromJwa(header['alg']);
  if (algorithm == null ||
      (allowedAlgorithms != null && !allowedAlgorithms.contains(algorithm))) {
    problems.add(DPoPProofProblem.unsupportedAlgorithm);
  }

  final ECPublicKey? key =
      algorithm == null ? null : _publicKeyOf(header['jwk'], algorithm);
  if (algorithm != null && key == null) {
    problems.add(DPoPProofProblem.badJwk);
  }
  final String? thumbprint = key == null
      ? null
      : dpopThumbprint(_stringMembers(header['jwk']! as Map<Object?, Object?>));

  if (key != null && algorithm != null) {
    final Uint8List? signature = _decodeBytes(segments[2]);
    final Uint8List signingInput = Uint8List.fromList(
      utf8.encode('${segments[0]}.${segments[1]}'),
    );
    if (signature == null ||
        !verifyJws(algorithm, key, signingInput, signature)) {
      problems.add(DPoPProofProblem.badSignature);
    }
  }

  _checkClaims(
    claims,
    problems,
    method: method,
    url: url,
    accessToken: accessToken,
    nonce: nonce,
    now: moment,
    maxAge: maxAge,
    clockSkew: clockSkew,
    seenJtis: seenJtis,
  );

  final String? boundJkt = requireTokenBinding ? _boundJkt(accessToken) : null;
  if ((expectedJkt != null && thumbprint != expectedJkt) ||
      (requireTokenBinding && (boundJkt == null || thumbprint != boundJkt))) {
    problems.add(DPoPProofProblem.keyMismatch);
  }

  if (nonceIssuer != null) {
    final Object? claimed = claims['nonce'];
    if (claimed is! String || !nonceIssuer.verify(claimed, now: moment)) {
      problems.add(DPoPProofProblem.nonceMismatch);
    }
  }

  // Last, so only a proof that is otherwise good uses up its `jti`.
  if (problems.isEmpty &&
      replayStore != null &&
      !replayStore.add(
        claims['jti']! as String,
        expiresAt: _instantOf(claims['iat']! as num).add(maxAge),
        now: moment,
      )) {
    problems.add(DPoPProofProblem.replayed);
  }

  if (problems.isEmpty) {
    seenJtis?.add(claims['jti']! as String);
  }
  return DPoPProofValidation(
    problems: List<DPoPProofProblem>.unmodifiable(problems),
    header: Map<String, Object?>.unmodifiable(header),
    claims: Map<String, Object?>.unmodifiable(claims),
    algorithm: algorithm,
    thumbprint: thumbprint,
  );
}

void _checkClaims(
  Map<String, Object?> claims,
  List<DPoPProofProblem> problems, {
  required String method,
  required Uri url,
  required String? accessToken,
  required String? nonce,
  required DateTime now,
  required Duration maxAge,
  required Duration clockSkew,
  required Set<String>? seenJtis,
}) {
  final Object? htm = claims['htm'];
  final Object? htu = claims['htu'];
  final Object? iat = claims['iat'];
  final Object? jti = claims['jti'];
  if (htm is! String ||
      htu is! String ||
      iat is! num ||
      !iat.isFinite ||
      jti is! String ||
      jti.isEmpty) {
    problems.add(DPoPProofProblem.missingClaim);
  }

  if (htm is String && htm != method.toUpperCase()) {
    problems.add(DPoPProofProblem.methodMismatch);
  }
  if (htu is String && htu != UnsignedProof.htuOf(url)) {
    problems.add(DPoPProofProblem.urlMismatch);
  }
  if (iat is! num || !iat.isFinite) {
    // Already reported as a missing claim.
  } else if (iat > _maxEpochSeconds) {
    problems.add(DPoPProofProblem.notYetValid);
  } else if (iat < -_maxEpochSeconds) {
    problems.add(DPoPProofProblem.expired);
  } else {
    final Duration age = now.difference(_instantOf(iat));
    if (age > maxAge) {
      problems.add(DPoPProofProblem.expired);
    } else if (age < -clockSkew) {
      problems.add(DPoPProofProblem.notYetValid);
    }
  }
  if (jti is String && (seenJtis?.contains(jti) ?? false)) {
    problems.add(DPoPProofProblem.replayed);
  }
  if (accessToken != null &&
      claims['ath'] !=
          base64UrlUnpadded(sha256.convert(utf8.encode(accessToken)).bytes)) {
    problems.add(DPoPProofProblem.tokenMismatch);
  }
  if (nonce != null && claims['nonce'] != nonce) {
    problems.add(DPoPProofProblem.nonceMismatch);
  }
}

/// The furthest from the epoch, in seconds, that a `DateTime` can hold.
const int _maxEpochSeconds = 8640000000000;

/// An `iat` in seconds, which RFC 7519 §2 lets carry a fraction.
DateTime _instantOf(num seconds) => DateTime.fromMillisecondsSinceEpoch(
      (seconds * 1000).floor(),
      isUtc: true,
    );

/// The `cnf.jkt` of a JWT [token], or `null` if it has none that is a string.
String? _boundJkt(String? token) {
  final List<String> parts = token?.split('.') ?? const <String>[];
  final Map<String, Object?>? payload =
      parts.length == 3 ? _decodeObject(parts[1]) : null;
  final Object? cnf = payload?['cnf'];
  final Object? jkt = cnf is Map<Object?, Object?> ? cnf['jkt'] : null;
  return jkt is String ? jkt : null;
}

final RegExp _base64UrlText = RegExp(r'^[A-Za-z0-9_-]*$');

Uint8List? _decodeBytes(String segment) {
  // JOSE is unpadded base64url; refuse anything else so two encodings of one
  // proof cannot both be accepted.
  if (!_base64UrlText.hasMatch(segment)) {
    return null;
  }
  try {
    return base64Url.decode(base64Url.normalize(segment));
  } on FormatException {
    return null;
  }
}

Map<String, Object?>? _decodeObject(String segment) {
  final Uint8List? bytes = _decodeBytes(segment);
  if (bytes == null) {
    return null;
  }
  try {
    final Object? decoded = jsonDecode(utf8.decode(bytes));
    return decoded is Map<String, dynamic>
        ? Map<String, Object?>.of(decoded)
        : null;
  } on FormatException {
    return null;
  }
}

/// The string-valued members of [jwk]; a thumbprint reads nothing else.
Map<String, String> _stringMembers(Map<Object?, Object?> jwk) =>
    <String, String>{
      for (final MapEntry<Object?, Object?> e in jwk.entries)
        if (e.key is String && e.value is String)
          e.key! as String: e.value! as String,
    };

/// The public key [jwk] describes, or `null` unless it is a public EC key on
/// [algorithm]'s curve with full-width coordinates that lie on the curve.
ECPublicKey? _publicKeyOf(Object? jwk, DPoPAlgorithm algorithm) {
  if (jwk is! Map<Object?, Object?> ||
      jwk['kty'] != 'EC' ||
      jwk['crv'] != algorithm.curve ||
      jwk.containsKey('d')) {
    return null;
  }
  final Uint8List? x = _coordinate(jwk['x'], algorithm.coordinateBytes);
  final Uint8List? y = _coordinate(jwk['y'], algorithm.coordinateBytes);
  if (x == null || y == null) {
    return null;
  }
  final ECDomainParameters parameters = domainFor(algorithm);
  final BigInt px = os2ip(x);
  final BigInt py = os2ip(y);
  if (!_isOnCurve(parameters, px, py)) {
    return null;
  }
  return ECPublicKey(parameters.curve.createPoint(px, py), parameters);
}

Uint8List? _coordinate(Object? value, int width) {
  if (value is! String) {
    return null;
  }
  final Uint8List? bytes = _decodeBytes(value);
  return bytes != null && bytes.length == width ? bytes : null;
}

/// Whether `(x, y)` satisfies `y^2 = x^3 + ax + b` over the curve's field,
/// with both coordinates reduced.
bool _isOnCurve(ECDomainParameters parameters, BigInt x, BigInt y) {
  final dynamic curve = parameters.curve;
  final BigInt p = curve.q as BigInt;
  if (x >= p || y >= p) {
    return false;
  }
  final BigInt a = (curve.a as ECFieldElement).toBigInteger()!;
  final BigInt b = (curve.b as ECFieldElement).toBigInteger()!;
  return (y * y) % p == (x * x % p * x + a * x + b) % p;
}
