import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

String b64(Object value) => base64Url
    .encode(value is String ? utf8.encode(value) : value as List<int>)
    .replaceAll('=', '');

Map<String, dynamic> part(String jwt, int i) => jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(jwt.split('.')[i]))),
    ) as Map<String, dynamic>;

/// [jwt] with its payload replaced, keeping the original signature.
String withPayload(String jwt, Map<String, dynamic> payload) {
  final List<String> p = jwt.split('.');
  return '${p[0]}.${b64(jsonEncode(payload))}.${p[2]}';
}

String withHeader(String jwt, Map<String, dynamic> header) {
  final List<String> p = jwt.split('.');
  return '${b64(jsonEncode(header))}.${p[1]}.${p[2]}';
}

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders?limit=2#frag');
  final DateTime now = DateTime.utc(2026, 1, 1, 12);
  late DPoPKeyPair key;
  late DPoPClient client;

  setUp(() {
    key = DPoPKeyPair.generate();
    client = DPoPClient(key);
  });

  DPoPProof proof({
    String? accessToken,
    String? nonce,
    DateTime? issuedAt,
    String? jwtId,
  }) =>
      client.createProof(
        url: url,
        method: 'post',
        accessToken: accessToken,
        nonce: nonce,
        issuedAt: issuedAt ?? now,
        jwtId: jwtId,
      );

  DPoPProofValidation check(
    String token, {
    String? accessToken,
    String? nonce,
    DateTime? at,
    Set<String>? seenJtis,
    Duration maxAge = const Duration(seconds: 60),
  }) =>
      validateDPoPProof(
        token,
        method: 'POST',
        url: url,
        accessToken: accessToken,
        nonce: nonce,
        now: at ?? now,
        maxAge: maxAge,
        seenJtis: seenJtis,
      );

  group('a valid proof', () {
    test('passes and exposes the key, claims and thumbprint', () {
      final DPoPProofValidation result = check(proof().token);
      expect(result.isValid, isTrue, reason: '${result.problems}');
      expect(result.problems, isEmpty);
      expect(result.thumbprint, key.thumbprint);
      expect(result.algorithm, DPoPAlgorithm.es256);
      expect(result.claims['htm'], 'POST');
      expect(result.header['typ'], 'dpop+jwt');
    });

    test('passes with an access token and a nonce', () {
      final DPoPProofValidation result = check(
        proof(accessToken: 'tok', nonce: 'n1').token,
        accessToken: 'tok',
        nonce: 'n1',
      );
      expect(result.isValid, isTrue, reason: '${result.problems}');
    });

    test('passes within clock skew of the future and the past', () {
      final String token = proof().token;
      expect(
        check(token, at: now.add(const Duration(seconds: 59))).isValid,
        isTrue,
      );
      expect(
        check(token, at: now.subtract(const Duration(seconds: 4))).isValid,
        isTrue,
      );
    });
  });

  group('rejections', () {
    void expectProblem(DPoPProofValidation r, DPoPProofProblem p) {
      expect(r.isValid, isFalse);
      expect(r.problems, contains(p));
    }

    test('malformed input', () {
      expectProblem(check('not.a.jwt'), DPoPProofProblem.malformed);
      expectProblem(check('a.b'), DPoPProofProblem.malformed);
      expectProblem(check(''), DPoPProofProblem.malformed);
    });

    test('a critical header extension', () {
      final String token = proof().token;
      final Map<String, dynamic> header = part(token, 0)
        ..['crit'] = <String>['zzz'];
      expectProblem(
        check(withHeader(token, header)),
        DPoPProofProblem.malformed,
      );
    });

    test('a tampered payload fails the signature', () {
      final String token = proof().token;
      final Map<String, dynamic> claims = part(token, 1);
      claims['jti'] = 'other';
      expectProblem(
        check(withPayload(token, claims)),
        DPoPProofProblem.badSignature,
      );
    });

    test('a signature by another key fails', () {
      final String token = proof().token;
      final DPoPKeyPair other = DPoPKeyPair.generate();
      final Map<String, dynamic> header = part(token, 0)..['jwk'] = other.jwk;
      expectProblem(
        check(withHeader(token, header)),
        DPoPProofProblem.badSignature,
      );
    });

    test('wrong method and url', () {
      final String token = proof().token;
      expectProblem(
        validateDPoPProof(token, method: 'GET', url: url, now: now),
        DPoPProofProblem.methodMismatch,
      );
      expectProblem(
        validateDPoPProof(
          token,
          method: 'POST',
          url: Uri.parse('https://api.example.com/other'),
          now: now,
        ),
        DPoPProofProblem.urlMismatch,
      );
    });

    test('too old and from the future', () {
      final String token = proof().token;
      expectProblem(
        check(token, at: now.add(const Duration(seconds: 61))),
        DPoPProofProblem.expired,
      );
      expectProblem(
        check(token, at: now.subtract(const Duration(minutes: 5))),
        DPoPProofProblem.notYetValid,
      );
    });

    test('replayed jti', () {
      final String token = proof(jwtId: 'abc').token;
      final Set<String> seen = <String>{};
      expect(check(token, seenJtis: seen).isValid, isTrue);
      expect(seen, <String>{'abc'});
      expectProblem(check(token, seenJtis: seen), DPoPProofProblem.replayed);
    });

    test('a failed proof is not recorded as seen', () {
      final Set<String> seen = <String>{};
      check(
        proof(jwtId: 'zzz').token,
        at: now.add(const Duration(hours: 1)),
        seenJtis: seen,
      );
      expect(seen, isEmpty);
    });

    test('access token binding', () {
      final String token = proof(accessToken: 'tok').token;
      expectProblem(
        check(token, accessToken: 'different'),
        DPoPProofProblem.tokenMismatch,
      );
      expectProblem(
        check(proof().token, accessToken: 'tok'),
        DPoPProofProblem.tokenMismatch,
      );
    });

    test('nonce', () {
      expectProblem(
        check(proof(nonce: 'a').token, nonce: 'b'),
        DPoPProofProblem.nonceMismatch,
      );
      expectProblem(
        check(proof().token, nonce: 'b'),
        DPoPProofProblem.nonceMismatch,
      );
    });

    test('wrong typ and unsupported alg', () {
      final String token = proof().token;
      expectProblem(
        check(withHeader(token, part(token, 0)..['typ'] = 'JWT')),
        DPoPProofProblem.badType,
      );
      for (final String alg in <String>['none', 'HS256', 'RS256', 'ES256K']) {
        expectProblem(
          check(withHeader(token, part(token, 0)..['alg'] = alg)),
          DPoPProofProblem.unsupportedAlgorithm,
        );
      }
    });

    test('a jwk carrying the private scalar, or missing, is refused', () {
      final String token = proof().token;
      expectProblem(
        check(withHeader(token, part(token, 0)..['jwk'] = key.privateJwk)),
        DPoPProofProblem.badJwk,
      );
      expectProblem(
        check(withHeader(token, part(token, 0)..remove('jwk'))),
        DPoPProofProblem.badJwk,
      );
    });

    test('a jwk point off the curve is refused', () {
      final String token = proof().token;
      final Map<String, dynamic> bad = <String, dynamic>{
        ...key.jwk,
        'y': key.jwk['x'],
      };
      expectProblem(
        check(withHeader(token, part(token, 0)..['jwk'] = bad)),
        DPoPProofProblem.badJwk,
      );
    });

    test('a missing jti', () {
      final String token = proof().token;
      expectProblem(
        check(withPayload(token, part(token, 1)..remove('jti'))),
        DPoPProofProblem.missingClaim,
      );
    });

    test('truncated and all-zero signatures are refused', () {
      final String token = proof().token;
      final List<String> p = token.split('.');
      expectProblem(
        check('${p[0]}.${p[1]}.${b64(List<int>.filled(63, 1))}'),
        DPoPProofProblem.badSignature,
      );
      expectProblem(
        check('${p[0]}.${p[1]}.${b64(List<int>.filled(64, 0))}'),
        DPoPProofProblem.badSignature,
      );
    });
  });
}
