import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders');
  late DateTime time;
  DateTime now() => time;
  setUp(() => time = DateTime.utc(2026, 1, 1, 12));

  group('DPoPChallenge', () {
    test('reads the DPoP challenge among other schemes', () {
      final DPoPChallenge challenge = DPoPChallenge.parse(
        'Bearer realm="a, DPoP error=x", DPoP algs="ES256 RS256 ES384", '
        'error="use_dpop_nonce", error_description="say \\"n\\"", '
        'Basic realm="b"',
      )!;
      expect(challenge.error, DPoPErrorCode.useDpopNonce);
      expect(challenge.errorDescription, 'say "n"');
      expect(challenge.algorithms, <DPoPAlgorithm>[
        DPoPAlgorithm.es256,
        DPoPAlgorithm.es384,
      ]);
      expect(challenge.params.containsKey('realm'), isFalse);
    });

    test('types unknown and absent errors, and ignores other schemes', () {
      expect(
        DPoPChallenge.parse('DPoP error="nope"')!.error,
        DPoPErrorCode.other,
      );
      expect(DPoPChallenge.parse('DPoP')!.error, isNull);
      expect(DPoPChallenge.parse('Bearer error="invalid_token"'), isNull);
      expect(DPoPChallenge.parse(null), isNull);
      expect(DPoPChallenge.parse('DPoP error="open'), isNotNull);
    });
  });

  group('DPoPServerClock', () {
    test('dates proofs by the server that sent Date, and only for it', () {
      final DPoPServerClock clock = DPoPServerClock(clock: now);
      expect(
        clock.update(url, <String, String>{
          'Date': 'Thu, 01 Jan 2026 12:10:00 GMT',
        }),
        isTrue,
      );
      expect(clock.offsetFor(url), const Duration(minutes: 10));
      expect(
        clock.offsetFor(Uri.parse('https://other.example.com')),
        Duration.zero,
      );
      final DPoPProof proof = DPoPClient(
        DPoPKeyPair.generate(),
        serverClock: clock,
      ).createProof(url: url, method: 'GET');
      expect(proof.issuedAt, DateTime.utc(2026, 1, 1, 12, 10));
    });

    test('ignores a missing or impossible Date', () {
      final DPoPServerClock clock = DPoPServerClock(clock: now);
      for (final String bad in <String>[
        'yesterday',
        'Thu, 31 Feb 2026 12:00:00 GMT',
        'Thu, 01 Jan 2026 25:00:00 GMT',
      ]) {
        expect(clock.update(url, <String, String>{'date': bad}), isFalse);
      }
      expect(clock.update(url, <String, String>{}), isFalse);
      expect(clock.offsetFor(url), Duration.zero);
    });

    test('works with DPoPSignerClient', () async {
      final DPoPServerClock clock = DPoPServerClock(
        clock: now,
      )..update(url, <String, String>{'date': 'Thu, 01 Jan 2026 11:00:00 GMT'});
      final DPoPProof proof = await DPoPSignerClient(
        DPoPKeyPair.generate(),
        serverClock: clock,
      ).createProof(url: url, method: 'GET');
      expect(proof.issuedAt, DateTime.utc(2026, 1, 1, 11));
    });
  });

  test('dpopAuthorizationUrl adds dpop_jkt and keeps the query', () {
    final String jkt = DPoPKeyPair.generate().thumbprint;
    final Uri result = dpopAuthorizationUrl(
      Uri.parse(
        'https://as.example.com/authorize?resource=a&resource=b&dpop_jkt=old',
      ),
      jkt,
    );
    expect(result.queryParametersAll['resource'], <String>['a', 'b']);
    expect(result.queryParametersAll['dpop_jkt'], <String>[jkt]);
    expect(() => dpopAuthorizationUrl(url, 'short'), throwsArgumentError);
  });

  test('fromServerMetadata follows the preference order', () {
    const Map<String, Object?> metadata = <String, Object?>{
      'dpop_signing_alg_values_supported': <Object?>['RS256', 'ES384', 'ES256'],
    };
    expect(DPoPAlgorithm.fromServerMetadata(metadata), DPoPAlgorithm.es256);
    expect(
      DPoPAlgorithm.fromServerMetadata(
        metadata,
        preference: <DPoPAlgorithm>[DPoPAlgorithm.es384],
      ),
      DPoPAlgorithm.es384,
    );
    expect(DPoPAlgorithm.fromServerMetadata(<String, Object?>{}), isNull);
    expect(
      DPoPAlgorithm.fromServerMetadata(<String, Object?>{
        'dpop_signing_alg_values_supported': 'ES256',
      }),
      isNull,
    );
  });

  group('replay store', () {
    test('rejects a replay and forgets expired jtis', () {
      final DPoPKeyPair pair = DPoPKeyPair.generate();
      final InMemoryDPoPReplayStore store = InMemoryDPoPReplayStore();
      final String token = DPoPClient(
        pair,
      ).createProof(url: url, method: 'GET', issuedAt: time).token;
      DPoPProofValidation check({Set<String>? seen}) => validateDPoPProof(
            token,
            method: 'GET',
            url: url,
            now: time,
            replayStore: store,
            seenJtis: seen,
          );
      expect(check().isValid, isTrue);
      final Set<String> seen = <String>{};
      expect(check(seen: seen).problems, <DPoPProofProblem>[
        DPoPProofProblem.replayed,
      ]);
      expect(seen, isEmpty);
      time = time.add(const Duration(seconds: 60));
      expect(check().problems, <DPoPProofProblem>[DPoPProofProblem.replayed]);
    });

    test('does not record the jti of a rejected proof', () {
      final InMemoryDPoPReplayStore store = InMemoryDPoPReplayStore();
      final String token = DPoPClient(
        DPoPKeyPair.generate(),
      ).createProof(url: url, method: 'GET').token;
      validateDPoPProof(token, method: 'PUT', url: url, replayStore: store);
      expect(store.length, 0);
    });

    test('purges expired entries', () {
      final InMemoryDPoPReplayStore store = InMemoryDPoPReplayStore();
      for (int i = 0; i < 1023; i++) {
        store.add('$i', expiresAt: time, now: time);
      }
      final DateTime later = time.add(const Duration(seconds: 1));
      store.add('last', expiresAt: later, now: later);
      expect(store.length, 1);
    });
  });

  group('DPoPNonceIssuer', () {
    final List<int> secret = List<int>.generate(32, (int i) => i);
    DPoPNonceIssuer issuer([List<int>? key]) =>
        DPoPNonceIssuer(secret: key ?? secret, clock: now);

    test('a sibling with the same secret accepts the nonce until ttl', () {
      final String nonce = issuer().issue();
      expect(issuer().verify(nonce), isTrue);
      time = time.add(const Duration(minutes: 5));
      expect(issuer().verify(nonce), isTrue);
      time = time.add(const Duration(seconds: 1));
      expect(issuer().verify(nonce), isFalse);
    });

    test('rejects tampering, another secret, the future and junk', () {
      final String nonce = issuer().issue();
      final List<String> parts = nonce.split('.');
      final String moved = '${int.parse(parts[0]) + 1}.${parts[1]}.${parts[2]}';
      expect(issuer().verify(moved), isFalse);
      expect(issuer(List<int>.filled(32, 1)).verify(nonce), isFalse);
      expect(
        issuer().verify(nonce, now: time.subtract(const Duration(seconds: 6))),
        isFalse,
      );
      for (final String junk in <String>['', 'a.b.c', '1.a', '$nonce.x']) {
        expect(issuer().verify(junk), isFalse);
      }
      expect(issuer().issue(), isNot(nonce));
      expect(() => issuer(<int>[1, 2, 3]), throwsArgumentError);
    });

    test('validateDPoPProof requires one of its nonces', () {
      final DPoPClient client = DPoPClient(DPoPKeyPair.generate());
      DPoPProofValidation check(String? nonce) => validateDPoPProof(
            client
                .createProof(
                    url: url, method: 'GET', nonce: nonce, issuedAt: time)
                .token,
            method: 'GET',
            url: url,
            now: time,
            nonceIssuer: issuer(),
          );
      expect(check(issuer().issue()).isValid, isTrue);
      for (final String? bad in <String?>[null, 'made-up']) {
        expect(check(bad).problems, <DPoPProofProblem>[
          DPoPProofProblem.nonceMismatch,
        ]);
      }
    });
  });

  test('PKCS#8 export restores the same key on every curve', () {
    for (final DPoPAlgorithm algorithm in DPoPAlgorithm.values) {
      final DPoPKeyPair pair = DPoPKeyPair.generate(algorithm: algorithm);
      expect(
        pair.privateKeyPkcs8Pem,
        startsWith('-----BEGIN PRIVATE KEY-----'),
      );
      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateKeyPem(
        pair.privateKeyPkcs8Pem,
      );
      expect(restored.thumbprint, pair.thumbprint);
      expect(restored.algorithm, algorithm);
    }
  });

  test('DPoPIssuerKeys keeps one key per issuer', () async {
    final Map<String, InMemoryDPoPKeyStorage> slots =
        <String, InMemoryDPoPKeyStorage>{};
    final List<String> rotated = <String>[];
    final DPoPIssuerKeys keys = DPoPIssuerKeys(
      storageFor: (String issuer) =>
          slots.putIfAbsent(issuer, InMemoryDPoPKeyStorage.new),
      onRotated:
          (String issuer, DPoPKeyPair? previous, DPoPKeyPair next) async =>
              rotated.add(issuer),
    );
    final DPoPKeyPair a = await keys.forIssuer('https://a').current();
    final DPoPKeyPair b = await keys.forIssuer('https://b').current();
    expect(a.thumbprint, isNot(b.thumbprint));
    expect(keys.forIssuer('https://a'), same(keys.forIssuer('https://a')));
    expect(rotated, <String>['https://a', 'https://b']);
    expect(() => keys.forIssuer(''), throwsArgumentError);
    expect(
      () => DPoPIssuerKeys(
        storageFor: (String _) => InMemoryDPoPKeyStorage(),
        maxAge: Duration.zero,
      ),
      throwsArgumentError,
    );
  });

  group('DPoPSignerRotator', () {
    late _Keystore keystore;
    late InMemoryDPoPKeyStorage storage;
    DPoPSignerRotator rotator({DPoPSignerRotationCallback? onRotated}) =>
        DPoPSignerRotator(
          storage: storage,
          provider: keystore,
          onRotated: onRotated,
          clock: now,
        );
    setUp(() {
      keystore = _Keystore();
      storage = InMemoryDPoPKeyStorage();
    });

    test('keeps a young key, restores it and replaces an old one', () async {
      final DPoPSigner first = await rotator().current();
      final DPoPSignerRotator second = rotator();
      expect((await second.current()).publicJwk, first.publicJwk);
      expect(await storage.read(), isNot(contains('"d"')));
      time = time.add(const Duration(days: 31));
      final DPoPSigner next = await second.current();
      expect(next.publicJwk, isNot(first.publicJwk));
      expect(second.previousThumbprint, dpopThumbprint(first.publicJwk));
      expect(second.createdAt, time);
      expect(keystore.keys, hasLength(1));
    });

    test('the old key lives until onRotated completes', () async {
      final List<int> held = <int>[];
      final DPoPSignerRotator r = rotator(
        onRotated: (DPoPSigner? previous, DPoPSigner next) async =>
            held.add(keystore.keys.length),
      );
      await r.current();
      await r.rotate();
      expect(held, <int>[1, 2]);
      expect(keystore.keys, hasLength(1));
    });

    test('onRotated may call back into the rotator', () async {
      late final DPoPSignerRotator r;
      r = rotator(
        onRotated: (DPoPSigner? previous, DPoPSigner next) async => r.current(),
      );
      await r.current().timeout(const Duration(seconds: 5));
    });

    test('returns the live signer when onRotated rotates again', () async {
      late final DPoPSignerRotator r;
      bool again = true;
      r = rotator(
        onRotated: (DPoPSigner? previous, DPoPSigner next) async {
          if (again) {
            again = false;
            await r.rotate();
          }
        },
      );
      final DPoPSigner signer = await r.current();
      expect(signer.publicJwk, keystore.keys.values.single.publicJwk);
    });

    test('fails rather than return a signer onRotated cleared', () async {
      late final DPoPSignerRotator r;
      r = rotator(
        onRotated: (DPoPSigner? previous, DPoPSigner next) => r.clear(),
      );
      await expectLater(r.current(), throwsStateError);
      expect(keystore.keys, isEmpty);
    });

    test('concurrent calls from onRotated run one at a time', () async {
      late final DPoPSignerRotator r;
      bool again = true;
      r = rotator(
        onRotated: (DPoPSigner? previous, DPoPSigner next) async {
          if (again) {
            again = false;
            await Future.wait(<Future<DPoPSigner>>[r.rotate(), r.rotate()]);
          }
        },
      );
      await r.current().timeout(const Duration(seconds: 5));
      expect(keystore.keys, hasLength(1));
    });

    test('a failed write leaves no orphaned key', () async {
      final DPoPSignerRotator r = DPoPSignerRotator(
        storage: _FailingStorage(),
        provider: keystore,
      );
      await expectLater(r.current(), throwsStateError);
      expect(keystore.keys, isEmpty);
    });

    test('a lost or unreadable key throws until cleared', () async {
      await rotator().current();
      keystore.keys.clear();
      await expectLater(rotator().current(), throwsStateError);
      await storage.write('junk');
      await expectLater(rotator().current(), throwsFormatException);
      await rotator().clear();
      expect(await storage.read(), isNull);
      await rotator().current();
      await rotator().clear();
      expect(keystore.keys, isEmpty);
    });
  });
}

class _Keystore implements DPoPSignerProvider {
  final Map<String, DPoPKeyPair> keys = <String, DPoPKeyPair>{};

  @override
  Future<DPoPSigner> generate(String keyId) async =>
      keys[keyId] = DPoPKeyPair.generate();

  @override
  Future<DPoPSigner?> load(String keyId) async => keys[keyId];

  @override
  Future<void> delete(String keyId) async => keys.remove(keyId);
}

class _FailingStorage extends InMemoryDPoPKeyStorage {
  @override
  Future<void> write(String value) async => throw StateError('disk full');
}
