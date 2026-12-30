import 'dart:convert';

/// A token endpoint's response (RFC 6749 §5.1), read with DPoP in mind.
///
/// ```dart
/// final tokens = DPoPTokenResponse.fromJson(jsonDecode(response.body));
/// tokens.ensureBoundTo(keyPair.thumbprint);
/// ```
class DPoPTokenResponse {
  /// Creates a response from its members.
  const DPoPTokenResponse({
    required this.accessToken,
    required this.tokenType,
    this.expiresIn,
    this.refreshToken,
    this.scope,
  });

  /// Reads the decoded JSON body. `expires_in` may be a number or, as some
  /// servers send it, a numeric string.
  ///
  /// Throws a [FormatException], which never quotes a token, if
  /// `access_token` or `token_type` is missing or any member is mistyped.
  factory DPoPTokenResponse.fromJson(Map<String, Object?> json) {
    String? text(String name) {
      final Object? value = json[name];
      if (value != null && value is! String) {
        throw FormatException('Token response "$name" is not a string.');
      }
      return value as String?;
    }

    final String? accessToken = text('access_token');
    final String? tokenType = text('token_type');
    if (accessToken == null || accessToken.isEmpty || tokenType == null) {
      throw const FormatException(
        'Token response lacks "access_token" or "token_type".',
      );
    }
    final Object? raw = json['expires_in'];
    final num? seconds = switch (raw) {
      final num value => value,
      final String value => num.tryParse(value),
      _ => null,
    };
    if (raw != null &&
        (seconds == null || !(seconds >= 0 && seconds <= _maxSeconds))) {
      throw const FormatException(
        'Token response "expires_in" is not a number of seconds.',
      );
    }
    return DPoPTokenResponse(
      accessToken: accessToken,
      tokenType: tokenType,
      expiresIn: seconds == null ? null : Duration(seconds: seconds.floor()),
      refreshToken: text('refresh_token'),
      scope: text('scope'),
    );
  }

  /// Beyond this a `Duration` overflows.
  static const int _maxSeconds = 1000000000000;

  /// The access token.
  final String accessToken;

  /// The `token_type` as sent, `DPoP` for a bound token.
  final String tokenType;

  /// How long the access token lives from now, if the server said.
  final Duration? expiresIn;

  /// The refresh token, if one was issued.
  final String? refreshToken;

  /// The granted scope, if the server named it.
  final String? scope;

  /// Whether the server bound the token: `token_type` is `DPoP` in any case.
  bool get isDPoP => tokenType.toLowerCase() == 'dpop';

  /// Throws a [StateError] unless the token is a DPoP one and, when it is a
  /// JWT naming a `cnf.jkt`, that is [thumbprint].
  ///
  /// A server that ignored the proof answers `Bearer`, and that token works
  /// for whoever steals it (RFC 9449 §5). The token is not verified.
  void ensureBoundTo(String thumbprint) {
    if (!isDPoP) {
      throw StateError('The server issued a "$tokenType" token, not DPoP.');
    }
    final List<String> parts = accessToken.split('.');
    if (parts.length != 3) {
      return;
    }
    final Object? claims;
    try {
      claims = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );
    } on FormatException {
      return;
    }
    final Object? cnf = claims is Map<String, dynamic> ? claims['cnf'] : null;
    final Object? jkt = cnf is Map<String, dynamic> ? cnf['jkt'] : null;
    if (jkt is String && jkt != thumbprint) {
      throw StateError('The access token is bound to another key.');
    }
  }

  /// Names no token, so it is safe to log.
  @override
  String toString() => 'DPoPTokenResponse($tokenType, expiresIn: $expiresIn)';
}
