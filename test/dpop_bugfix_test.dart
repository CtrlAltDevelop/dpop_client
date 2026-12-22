import 'dart:async';
import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

typedef _Reply = ({int status, Map<String, String> headers});

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders');

  test('concurrent requests each retry with the nonce they lacked', () async {
    final DPoPNonceStore store = DPoPNonceStore();
    Future<_Reply> send() async {
      final String? used = store.nonceFor(url);
      await Future<void>.delayed(Duration.zero);
      return used == 'n'
          ? (status: 200, headers: <String, String>{})
          : (status: 401, headers: <String, String>{'dpop-nonce': 'n'});
    }

    Future<_Reply> call() => store.sendWithRetry<_Reply>(
          url: url,
          send: send,
          statusOf: (_Reply r) => r.status,
          headersOf: (_Reply r) => r.headers,
        );

    final List<_Reply> replies = await Future.wait(<Future<_Reply>>[
      call(),
      call(),
    ]);
    expect(replies.map((_Reply r) => r.status), <int>[200, 200]);
  });

  test('onRotated may call back into the rotator', () async {
    late final DPoPKeyRotator rotator;
    DPoPKeyPair? seen;
    rotator = DPoPKeyRotator(
      storage: InMemoryDPoPKeyStorage(),
      onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) async {
        seen = await rotator.current();
      },
    );
    final DPoPKeyPair key = await rotator.current().timeout(
          const Duration(seconds: 5),
        );
    expect(seen!.thumbprint, key.thumbprint);
  });

  test('returns the stored key when onRotated rotates again', () async {
    late final DPoPKeyRotator rotator;
    DPoPKeyPair? latest;
    rotator = DPoPKeyRotator(
      storage: InMemoryDPoPKeyStorage(),
      onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) async {
        if (previous == null) {
          latest = await rotator.rotate();
        }
      },
    );
    expect((await rotator.current()).thumbprint, latest!.thumbprint);
  });

  test('fails rather than return a key onRotated cleared', () async {
    late final DPoPKeyRotator rotator;
    rotator = DPoPKeyRotator(
      storage: InMemoryDPoPKeyStorage(),
      onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) => rotator.clear(),
    );
    await expectLater(rotator.current(), throwsStateError);
  });

  test('other callers still wait for onRotated to finish', () async {
    final Completer<void> gate = Completer<void>();
    final DPoPKeyRotator rotator = DPoPKeyRotator(
      storage: InMemoryDPoPKeyStorage(),
      onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) => gate.future,
    );
    final Future<DPoPKeyPair> first = rotator.current();
    bool done = false;
    final Future<void> second = rotator.current().then((_) => done = true);
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(done, isFalse);
    gate.complete();
    await first;
    await second;
  });

  group('validator', () {
    final DPoPKeyPair pair = DPoPKeyPair.generate();

    String proofWithIat(int iat) {
      String part(Object value) =>
          base64Url.encode(utf8.encode(jsonEncode(value))).replaceAll('=', '');
      return '${part(<String, Object>{
            'typ': 'dpop+jwt',
            'alg': 'ES256',
            'jwk': pair.jwk
          })}.'
          '${part(<String, Object>{
            'htm': 'GET',
            'htu': '$url',
            'iat': iat,
            'jti': 'j'
          })}.AA';
    }

    test('an out-of-range iat is a problem, not a throw', () {
      DPoPProofValidation check(int iat) =>
          validateDPoPProof(proofWithIat(iat), method: 'GET', url: url);
      // Below 2^53, so the literals also exist on the web.
      for (final int huge in <int>[9000000000000, 9007199254740991]) {
        expect(check(huge).problems, contains(DPoPProofProblem.notYetValid));
        expect(check(-huge).problems, contains(DPoPProofProblem.expired));
      }
    });

    test('accepts the method in the case the client accepts it', () {
      final DPoPProof proof = DPoPClient(
        pair,
      ).createProof(url: url, method: 'post');
      expect(
        validateDPoPProof(proof.token, method: 'post', url: url).problems,
        isEmpty,
      );
    });
  });

  test('a lone x or y in a private JWK is still checked', () {
    final Map<String, String> jwk = DPoPKeyPair.generate().privateJwk;
    final Map<String, String> other = DPoPKeyPair.generate().privateJwk;
    for (final String name in <String>['x', 'y']) {
      final Map<String, String> lone = <String, String>{
        'kty': 'EC',
        'crv': 'P-256',
        'd': jwk['d']!,
        name: other[name]!,
      };
      expect(() => DPoPKeyPair.fromPrivateJwk(lone), throwsArgumentError);
    }
  });
}
