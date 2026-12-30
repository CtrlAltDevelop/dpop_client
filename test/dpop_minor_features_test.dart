import 'dart:convert';
import 'dart:typed_data';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

String seg(Object? json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

String jwtBoundTo(String jkt) =>
    '${seg(<String, Object>{'alg': 'none'})}.${seg(<String, Object>{
          'cnf': <String, String>{'jkt': jkt},
        })}.sig';

class _Shared implements DPoPAsyncReplayStore {
  final Set<String> seen = <String>{};

  DateTime? expiresAt;

  @override
  Future<bool> add(String jti, {required DateTime expiresAt}) async {
    this.expiresAt = expiresAt;
    return seen.add(jti);
  }
}

class _Provider implements DPoPSignerProvider {
  @override
  Future<DPoPSigner> generate(String keyId) async => throw StateError('no hsm');

  @override
  Future<DPoPSigner?> load(String keyId) async => null;

  @override
  Future<void> delete(String keyId) async => throw StateError('cleanup');
}

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders');
  final DPoPKeyPair key = DPoPKeyPair.generate();
  final DPoPClient client = DPoPClient(key);

  group('validateDPoPRequest', () {
    final String token = jwtBoundTo(key.thumbprint);
    Map<String, String> headers() => client
        .createProof(url: url, method: 'GET', accessToken: token)
        .headers();
    DPoPRequestValidation check(Map<String, String> h) =>
        validateDPoPRequest(method: 'GET', url: url, headers: h);

    test('accepts what the client sends, whatever the header case', () {
      final DPoPRequestValidation result = check(<String, String>{
        for (final MapEntry<String, String> e in headers().entries)
          e.key.toLowerCase(): e.value,
      });
      expect(result.isValid, isTrue, reason: '${result.proof}');
      expect(result.accessToken, token);
      expect(result.challenge, isNull);
    });

    test('names what is missing or wrong', () {
      final Map<String, String> good = headers();
      final String proof = good['DPoP']!;
      expect(
        check(<String, String>{}).problem,
        DPoPRequestProblem.missingAuthorization,
      );
      expect(check(<String, String>{}).challenge!.error, isNull);
      expect(
        check(<String, String>{'authorization': 'Bearer $token'}).problem,
        DPoPRequestProblem.wrongScheme,
      );
      expect(
        check(<String, String>{'authorization': 'DPoP $token'}).problem,
        DPoPRequestProblem.missingProof,
      );
      expect(
        check(<String, String>{...good, 'DPoP': '$proof, $proof'}).problem,
        DPoPRequestProblem.multipleProofs,
      );
    });

    test('refuses a token bound to another key, and asks for a nonce', () {
      final String other = jwtBoundTo('x' * 43);
      final DPoPRequestValidation stolen = check(
        client
            .createProof(url: url, method: 'GET', accessToken: other)
            .headers(),
      );
      expect(stolen.challenge!.error, DPoPErrorCode.invalidToken);

      final DPoPRequestValidation noNonce = validateDPoPRequest(
        method: 'GET',
        url: url,
        headers: headers(),
        nonce: 'n1',
      );
      expect(noNonce.challenge!.error, DPoPErrorCode.useDpopNonce);
    });

    test('needs no token at a token endpoint', () {
      final DPoPRequestValidation result = validateDPoPRequest(
        method: 'POST',
        url: url,
        headers: <String, String>{
          ...client.createProof(url: url, method: 'POST').headers(),
          'Authorization': 'Basic abc',
        },
        requireAccessToken: false,
      );
      expect(result.isValid, isTrue);
    });
  });

  test('a built challenge round trips and cannot inject a header', () {
    final DPoPChallenge built = DPoPChallenge.build(
      error: DPoPErrorCode.invalidDpopProof,
      errorDescription: r'a "b" \c',
      algorithms: <DPoPAlgorithm>[DPoPAlgorithm.es256],
    );
    final DPoPChallenge read = DPoPChallenge.parse(built.toHeaderValue())!;
    expect(read.params, built.params);
    expect(
      () => DPoPChallenge.build(errorDescription: 'a\r\nb').toHeaderValue(),
      throwsArgumentError,
    );
    expect(
      () => DPoPChallenge.build(error: DPoPErrorCode.other),
      throwsArgumentError,
    );
  });

  test('a shared replay store refuses the second copy', () async {
    final _Shared store = _Shared();
    final String proof = client.createProof(url: url, method: 'GET').token;
    Future<DPoPProofValidation> run() => validateDPoPProofAsync(
          proof,
          method: 'GET',
          url: url,
          replayStore: store,
        );
    expect((await run()).isValid, isTrue);
    expect((await run()).problems, <DPoPProofProblem>[
      DPoPProofProblem.replayed,
    ]);
  });

  test('allowedAlgorithms narrows what is accepted', () {
    final DPoPProofValidation result = validateDPoPProof(
      client.createProof(url: url, method: 'GET').token,
      method: 'GET',
      url: url,
      allowedAlgorithms: <DPoPAlgorithm>{DPoPAlgorithm.es384},
    );
    expect(result.problems, <DPoPProofProblem>[
      DPoPProofProblem.unsupportedAlgorithm,
    ]);
  });

  test('a previous secret verifies but no longer issues', () {
    final List<int> old = List<int>.filled(32, 1);
    final List<int> fresh = List<int>.filled(32, 2);
    final String nonce = DPoPNonceIssuer(secret: old).issue();
    final DPoPNonceIssuer rotated = DPoPNonceIssuer(
      secret: fresh,
      previousSecrets: <List<int>>[old],
    );
    expect(rotated.verify(nonce), isTrue);
    expect(DPoPNonceIssuer(secret: fresh).verify(nonce), isFalse);
    expect(DPoPNonceIssuer(secret: old).verify(rotated.issue()), isFalse);
  });

  test('an absurd expires_in is refused, not overflowed', () {
    for (final Object value in <Object>[1e300, '1e300', 'NaN', -1]) {
      expect(
        () => DPoPTokenResponse.fromJson(<String, Object?>{
          'access_token': 'a',
          'token_type': 'DPoP',
          'expires_in': value,
        }),
        throwsFormatException,
        reason: '$value',
      );
    }
  });

  test('clearAll attempts every delete when one storage cannot be built',
      () async {
    final List<String> deleted = <String>[];
    final DPoPIssuerKeys keys = DPoPIssuerKeys(
      storageFor: (String issuer) => issuer == 'bad'
          ? throw StateError('no slot')
          : CallbackDPoPKeyStorage(
              read: () async => null,
              write: (String value) async {},
              delete: () async => deleted.add(issuer),
            ),
    );
    await expectLater(
      keys.clearAll(also: <String>['bad', 'b']),
      throwsStateError,
    );
    expect(deleted, <String>['b']);
  });

  test('a shared replay store holds the jti past maxAge', () async {
    final _Shared store = _Shared();
    final DPoPProof proof = client.createProof(url: url, method: 'GET');
    await validateDPoPProofAsync(
      proof.token,
      method: 'GET',
      url: url,
      replayStore: store,
    );
    expect(
      store.expiresAt,
      proof.issuedAt.toUtc().add(const Duration(seconds: 65)),
    );
  });

  test('a request with an opaque token is bound by expectedJkt', () {
    final InMemoryDPoPReplayStore replays = InMemoryDPoPReplayStore();
    final Map<String, String> headers = client
        .createProof(url: url, method: 'GET', accessToken: 'opaque')
        .headers();
    DPoPRequestValidation check({String? jkt}) => validateDPoPRequest(
          method: 'GET',
          url: url,
          headers: headers,
          expectedJkt: jkt,
          replayStore: replays,
        );
    expect(check().challenge!.error, DPoPErrorCode.invalidToken);
    expect(check(jkt: key.thumbprint).isValid, isTrue);
    expect(
      check(jkt: key.thumbprint).challenge!.error,
      DPoPErrorCode.invalidDpopProof,
    );
  });

  group('sendRequest', () {
    Future<void> check(
      Future<String> Function(
        Future<String> Function(Map<String, String>) send,
      ) run,
    ) async {
      final List<Object?> nonces = <Object?>[];
      final String result = await run((Map<String, String> h) async {
        final String payload = h['DPoP']!.split('.')[1];
        nonces.add(
          (jsonDecode(
            utf8.decode(base64Url.decode(base64Url.normalize(payload))),
          ) as Map<String, dynamic>)['nonce'],
        );
        return nonces.length == 1 ? '401' : '200';
      });
      expect(result, '200');
      expect(nonces, <Object?>[null, 'n1']);
    }

    test('retries once with the nonce, without a store', () async {
      await check(
        (Future<String> Function(Map<String, String>) send) =>
            client.sendRequest<String>(
          url: url,
          method: 'GET',
          send: send,
          statusOf: int.parse,
          headersOf: (_) => <String, String>{'DPoP-Nonce': 'n1'},
        ),
      );
    });

    test('does the same for a signer client, and reads Date', () async {
      final DPoPServerClock clock = DPoPServerClock(
        clock: () => DateTime.utc(2026),
      );
      await check(
        (Future<String> Function(Map<String, String>) send) =>
            DPoPSignerClient(key, serverClock: clock).sendRequest<String>(
          url: url,
          method: 'GET',
          send: send,
          statusOf: int.parse,
          headersOf: (_) => <String, String>{
            'dpop-nonce': 'n1',
            'date': 'Thu, 01 Jan 2026 00:01:00 GMT',
          },
        ),
      );
      expect(clock.offsetFor(url), const Duration(minutes: 1));
    });
  });

  test('extra claims are signed, and cannot override the own ones', () async {
    final DPoPProof proof = client.createProofWithClaims(
      url: url,
      method: 'GET',
      claims: <String, Object>{'tenant': 'a'},
    );
    final DPoPProof other = await DPoPSignerClient(key).createProofWithClaims(
      url: url,
      method: 'GET',
      claims: <String, Object>{'tenant': 'a'},
    );
    for (final DPoPProof p in <DPoPProof>[proof, other]) {
      expect(p.claims['tenant'], 'a');
      expect(p.header['typ'], 'dpop+jwt');
      expect(
        validateDPoPProof(p.token, method: 'GET', url: url).isValid,
        isTrue,
      );
    }
    expect(
      () => client.createProofWithClaims(
        url: url,
        method: 'GET',
        claims: <String, Object>{'htu': 'https://evil.example.com/'},
      ),
      throwsArgumentError,
    );
  });

  test('DPoPTokenResponse catches a downgrade and a foreign key', () {
    DPoPTokenResponse read(String type, String token) =>
        DPoPTokenResponse.fromJson(<String, Object?>{
          'access_token': token,
          'token_type': type,
          'expires_in': '60',
        });
    final DPoPTokenResponse good = read('dpop', jwtBoundTo(key.thumbprint));
    good.ensureBoundTo(key.thumbprint);
    expect(good.expiresIn, const Duration(minutes: 1));
    expect('$good', isNot(contains(good.accessToken)));
    read('DPoP', 'opaque').ensureBoundTo(key.thumbprint);
    expect(
      () => read('Bearer', 'opaque').ensureBoundTo(key.thumbprint),
      throwsStateError,
    );
    expect(
      () => read('DPoP', jwtBoundTo('other')).ensureBoundTo(key.thumbprint),
      throwsStateError,
    );
    expect(
      () => DPoPTokenResponse.fromJson(<String, Object?>{'token_type': 'DPoP'}),
      throwsFormatException,
    );
  });

  test('warm up, callback storage and clearAll', () async {
    dpopWarmUp();
    final Map<String, String> store = <String, String>{};
    final DPoPIssuerKeys keys = DPoPIssuerKeys(
      storageFor: (String issuer) => CallbackDPoPKeyStorage(
        read: () async => store[issuer],
        write: (String value) async => store[issuer] = value,
        delete: () async => store.remove(issuer),
      ),
    );
    await keys.forIssuer('a').current();
    store['b'] = 'left from an earlier run';
    expect(keys.issuers, <String>['a']);
    await keys.clearAll(also: <String>['b']);
    expect(store, isEmpty);
  });

  group('fixed', () {
    test('ES384 and ES512 verification still rejects a changed proof', () {
      for (final DPoPAlgorithm algorithm in <DPoPAlgorithm>[
        DPoPAlgorithm.es384,
        DPoPAlgorithm.es512,
      ]) {
        final DPoPClient large = DPoPClient(
          DPoPKeyPair.generate(algorithm: algorithm),
        );
        final List<String> a =
            large.createProof(url: url, method: 'GET').token.split('.');
        final List<String> b =
            large.createProof(url: url, method: 'GET').token.split('.');
        expect(
          validateDPoPProof(
            '${a[0]}.${a[1]}.${b[2]}',
            method: 'GET',
            url: url,
          ).problems,
          <DPoPProofProblem>[DPoPProofProblem.badSignature],
        );
      }
    });

    test('a fractional iat is read, not called missing', () async {
      final List<String> parts =
          client.createProof(url: url, method: 'GET').token.split('.');
      final DateTime now = DateTime.utc(2026);
      final String payload = seg(<String, Object>{
        'htm': 'GET',
        'htu': '$url',
        'iat': now.millisecondsSinceEpoch / 1000 + 0.5,
        'jti': 'j',
      });
      final Uint8List signature = await key.sign(
        Uint8List.fromList(utf8.encode('${parts[0]}.$payload')),
      );
      final DPoPProofValidation result = validateDPoPProof(
        '${parts[0]}.$payload.'
        '${base64Url.encode(signature).replaceAll('=', '')}',
        method: 'GET',
        url: url,
        now: now,
        replayStore: InMemoryDPoPReplayStore(),
      );
      expect(result.isValid, isTrue, reason: '$result');
    });

    test('a damaged key record is a FormatException', () async {
      final Map<String, String> jwk = key.privateJwk;
      final Map<String, String> wrong = DPoPKeyPair.generate().privateJwk;
      for (final (Map<String, String>, int) record
          in <(Map<String, String>, int)>[
        (<String, String>{...jwk, 'x': wrong['x']!}, 0),
        (jwk, 9000000000000000),
      ]) {
        final InMemoryDPoPKeyStorage storage = InMemoryDPoPKeyStorage();
        await storage.write(
          jsonEncode(<String, Object>{
            'v': 1,
            'jwk': record.$1,
            'createdAt': record.$2,
          }),
        );
        await expectLater(
          DPoPKeyRotator(storage: storage).current(),
          throwsFormatException,
        );
      }
      final InMemoryDPoPKeyStorage storage = InMemoryDPoPKeyStorage();
      await storage.write('{"v":1,"keyId":"k","createdAt":9000000000000000}');
      await expectLater(
        DPoPSignerRotator(storage: storage, provider: _Provider()).current(),
        throwsFormatException,
      );
    });

    test('a failing cleanup does not hide why generation failed', () async {
      await expectLater(
        DPoPSignerRotator(
          storage: InMemoryDPoPKeyStorage(),
          provider: _Provider(),
        ).current(),
        throwsA(
          isA<StateError>().having(
            (StateError e) => e.message,
            'message',
            'no hsm',
          ),
        ),
      );
    });
  });
}
