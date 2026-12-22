// A server binds an access token to a proof key through the token's
// `cnf.jkt` (RFC 9449 §6). These tests cover the validator's side of that:
// the proof's key must be the one the token names.
import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

String b64(String value) =>
    base64Url.encode(utf8.encode(value)).replaceAll('=', '');

/// An unsigned-looking JWT access token; the validator never verifies it.
String jwtWith(Map<String, Object?> claims) =>
    '${b64('{"alg":"none"}')}.${b64(jsonEncode(claims))}.sig';

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders');
  final DPoPKeyPair key = DPoPKeyPair.generate();
  final DPoPKeyPair other = DPoPKeyPair.generate();

  String proofFor(String? token) => DPoPClient(
        key,
      ).createProof(url: url, method: 'GET', accessToken: token).token;

  group('expectedJkt', () {
    test('accepts a proof signed by the key with that thumbprint', () {
      final DPoPProofValidation result = validateDPoPProof(
        proofFor(null),
        method: 'GET',
        url: url,
        expectedJkt: key.thumbprint,
      );
      expect(result.isValid, isTrue, reason: result.problems.join(', '));
    });

    test('rejects a proof signed by a different key', () {
      final DPoPProofValidation result = validateDPoPProof(
        proofFor(null),
        method: 'GET',
        url: url,
        expectedJkt: other.thumbprint,
      );
      expect(result.problems, <DPoPProofProblem>[DPoPProofProblem.keyMismatch]);
    });

    test('is not checked when omitted', () {
      expect(
        validateDPoPProof(proofFor(null), method: 'GET', url: url).isValid,
        isTrue,
      );
    });
  });

  group('requireTokenBinding', () {
    test('accepts a token whose cnf.jkt is the proof key', () {
      final String token = jwtWith(<String, Object?>{
        'cnf': <String, Object?>{'jkt': key.thumbprint},
      });
      final DPoPProofValidation result = validateDPoPProof(
        proofFor(token),
        method: 'GET',
        url: url,
        accessToken: token,
        requireTokenBinding: true,
      );
      expect(result.isValid, isTrue, reason: result.problems.join(', '));
    });

    test('rejects a token bound to another key', () {
      final String token = jwtWith(<String, Object?>{
        'cnf': <String, Object?>{'jkt': other.thumbprint},
      });
      final DPoPProofValidation result = validateDPoPProof(
        proofFor(token),
        method: 'GET',
        url: url,
        accessToken: token,
        requireTokenBinding: true,
      );
      expect(result.problems, <DPoPProofProblem>[DPoPProofProblem.keyMismatch]);
    });

    test('fails closed on a token with no readable cnf.jkt', () {
      for (final String token in <String>[
        jwtWith(<String, Object?>{'sub': 'x'}),
        jwtWith(<String, Object?>{'cnf': 'nope'}),
        jwtWith(<String, Object?>{
          'cnf': <String, Object?>{'jkt': 7},
        }),
        'opaque-token',
        'a.b.c',
      ]) {
        final DPoPProofValidation result = validateDPoPProof(
          proofFor(token),
          method: 'GET',
          url: url,
          accessToken: token,
          requireTokenBinding: true,
        );
        expect(
          result.problems,
          contains(DPoPProofProblem.keyMismatch),
          reason: token,
        );
      }
    });

    test('with no access token it cannot pass', () {
      final DPoPProofValidation result = validateDPoPProof(
        proofFor(null),
        method: 'GET',
        url: url,
        requireTokenBinding: true,
      );
      expect(result.problems, contains(DPoPProofProblem.keyMismatch));
    });
  });
}
