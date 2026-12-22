import 'dpop_algorithm.dart';

/// The `error` code of a DPoP challenge.
enum DPoPErrorCode {
  /// Retry with the nonce in the `DPoP-Nonce` header (RFC 9449 §8).
  useDpopNonce('use_dpop_nonce'),

  /// The server rejected the proof (RFC 9449 §7.1).
  invalidDpopProof('invalid_dpop_proof'),

  /// The access token is expired, revoked or bound to another key.
  invalidToken('invalid_token'),

  /// The request itself is malformed (RFC 6750 §3.1).
  invalidRequest('invalid_request'),

  /// The token does not carry the scope the resource needs.
  insufficientScope('insufficient_scope'),

  /// A code this package does not name; see [DPoPChallenge.params].
  other('');

  const DPoPErrorCode(this.value);

  /// The code as it appears on the wire. Empty for [other].
  final String value;
}

/// The `DPoP` challenge of a `WWW-Authenticate` response header, typed so it
/// can be switched on or thrown.
///
/// ```dart
/// final challenge = DPoPChallenge.parse(response.headers['www-authenticate']);
/// if (challenge?.error == DPoPErrorCode.invalidToken) {
///   await refreshTokens();
/// }
/// ```
class DPoPChallenge implements Exception {
  /// Wraps the auth parameters of a `DPoP` challenge, names in lower case.
  DPoPChallenge(Map<String, String> params)
      : params = Map<String, String>.unmodifiable(params);

  /// Reads the first `DPoP` challenge in [header], the value of
  /// `WWW-Authenticate`, which may list other schemes too.
  ///
  /// Returns `null` when [header] is `null` or names no `DPoP` challenge. The
  /// header is server input: unreadable parts are skipped, never thrown.
  static DPoPChallenge? parse(String? header) {
    Map<String, String>? params;
    for (final RegExpMatch match in _part.allMatches(header ?? '')) {
      final String name = match[1]!.toLowerCase();
      final String? value =
          match[2]?.replaceAllMapped(_escape, (Match m) => m[1]!) ?? match[3];
      if (value == null) {
        // A bare token starts the next challenge.
        if (params != null) {
          break;
        }
        if (name == 'dpop') {
          params = <String, String>{};
        }
      } else {
        params?.putIfAbsent(name, () => value);
      }
    }
    return params == null ? null : DPoPChallenge(params);
  }

  static const String _token = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+";

  /// A token, optionally followed by `=` and a quoted string or a token.
  static final RegExp _part = RegExp(
    '($_token)'
    r'(?:\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'
    '($_token)))?',
  );

  static final RegExp _escape = RegExp(r'\\(.)');

  /// Every auth parameter of the challenge, names in lower case.
  final Map<String, String> params;

  /// The `error` parameter as a [DPoPErrorCode], or `null` if the challenge
  /// states no error.
  DPoPErrorCode? get error {
    final String? code = params['error'];
    if (code == null) {
      return null;
    }
    return DPoPErrorCode.values.firstWhere(
      (DPoPErrorCode e) => e.value == code,
      orElse: () => DPoPErrorCode.other,
    );
  }

  /// The `error_description` parameter.
  String? get errorDescription => params['error_description'];

  /// The algorithms of the `algs` parameter that this package supports.
  List<DPoPAlgorithm> get algorithms => List<DPoPAlgorithm>.unmodifiable(
        (params['algs'] ?? '')
            .split(' ')
            .map(DPoPAlgorithm.fromJwa)
            .whereType<DPoPAlgorithm>(),
      );

  @override
  String toString() => 'DPoPChallenge(${params['error'] ?? 'no error'}'
      '${errorDescription == null ? '' : ': $errorDescription'})';
}
