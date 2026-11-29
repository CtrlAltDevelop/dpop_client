import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

import 'golden_key.dart';

/// The claims of a proof, read without verifying it — what a server sees.
Map<String, dynamic> payloadOf(String token) =>
    jsonDecode(
          utf8.decode(
            base64Url.decode(base64Url.normalize(token.split('.')[1])),
          ),
        )
        as Map<String, dynamic>;

void main() {
  final Uri api = Uri.parse('https://api.example.com/v1/orders?limit=20');
  final Uri auth = Uri.parse('https://auth.example.com/oauth2/token');

  group('DPoPNonceStore', () {
    test('has no nonce for a server that has not issued one', () {
      expect(DPoPNonceStore().nonceFor(api), isNull);
    });

    test('keeps the nonce a response issued', () {
      final DPoPNonceStore store = DPoPNonceStore();

      expect(store.update(api, <String, String>{'dpop-nonce': 'n-1'}), isTrue);

      expect(store.nonceFor(api), 'n-1');
    });

    test('reads the header whatever its case', () {
      final DPoPNonceStore store = DPoPNonceStore();

      store.update(api, <String, String>{'DPoP-Nonce': 'n-1'});

      expect(store.nonceFor(api), 'n-1');
    });

    test('reports a repeated nonce as nothing new, so a retry stops', () {
      final DPoPNonceStore store = DPoPNonceStore();
      store.update(api, <String, String>{'dpop-nonce': 'n-1'});

      expect(store.update(api, <String, String>{'dpop-nonce': 'n-1'}), isFalse);
    });

    test('reports a replacement nonce as new', () {
      final DPoPNonceStore store = DPoPNonceStore();
      store.update(api, <String, String>{'dpop-nonce': 'n-1'});

      expect(store.update(api, <String, String>{'dpop-nonce': 'n-2'}), isTrue);
      expect(store.nonceFor(api), 'n-2');
    });

    test('reports nothing new when the response carries no nonce', () {
      final DPoPNonceStore store = DPoPNonceStore();

      expect(
        store.update(api, <String, String>{'content-type': 'application/json'}),
        isFalse,
      );
      expect(store.nonceFor(api), isNull);
    });

    test('ignores an empty nonce header', () {
      final DPoPNonceStore store = DPoPNonceStore();

      expect(store.update(api, <String, String>{'dpop-nonce': ''}), isFalse);
      expect(store.nonceFor(api), isNull);
    });

    test('holds one nonce per origin', () {
      final DPoPNonceStore store = DPoPNonceStore();

      store.update(api, <String, String>{'dpop-nonce': 'api-1'});
      store.update(auth, <String, String>{'dpop-nonce': 'auth-1'});

      expect(store.nonceFor(api), 'api-1');
      expect(store.nonceFor(auth), 'auth-1');
    });

    test('shares one entry across paths, queries and the default port', () {
      final DPoPNonceStore store = DPoPNonceStore();

      store.update(api, <String, String>{'dpop-nonce': 'n-1'});

      expect(store.nonceFor(Uri.parse('https://api.example.com/v1/me')), 'n-1');
      expect(
        store.nonceFor(Uri.parse('https://api.example.com:443/v1/me')),
        'n-1',
      );
    });

    test('separates a non-default port and another scheme', () {
      final DPoPNonceStore store = DPoPNonceStore();

      store.update(api, <String, String>{'dpop-nonce': 'n-1'});

      expect(
        store.nonceFor(Uri.parse('https://api.example.com:8443/v1/me')),
        isNull,
      );
      expect(store.nonceFor(Uri.parse('http://api.example.com/v1/me')), isNull);
    });

    test('matches a wss URL to its default port', () {
      final DPoPNonceStore store = DPoPNonceStore();

      store.update(Uri.parse('wss://api.example.com:443/ws'), <String, String>{
        'dpop-nonce': 'n-1',
      });

      expect(store.nonceFor(Uri.parse('wss://api.example.com/ws')), 'n-1');
    });

    test('forget drops one origin and leaves the rest', () {
      final DPoPNonceStore store = DPoPNonceStore();
      store.update(api, <String, String>{'dpop-nonce': 'api-1'});
      store.update(auth, <String, String>{'dpop-nonce': 'auth-1'});

      store.forget(api);

      expect(store.nonceFor(api), isNull);
      expect(store.nonceFor(auth), 'auth-1');
    });

    test('clear drops every origin', () {
      final DPoPNonceStore store = DPoPNonceStore();
      store.update(api, <String, String>{'dpop-nonce': 'api-1'});
      store.update(auth, <String, String>{'dpop-nonce': 'auth-1'});

      store.clear();

      expect(store.nonceFor(api), isNull);
      expect(store.nonceFor(auth), isNull);
    });
  });

  group('a client holding a store', () {
    final DPoPKeyPair pair = DPoPKeyPair.fromPrivateKeyPem(goldenPrivateKeyPem);

    test('omits the nonce claim until a server has issued one', () {
      final DPoPClient client = DPoPClient(pair, nonces: DPoPNonceStore());

      final DPoPProof proof = client.createProof(url: api, method: 'GET');

      expect(payloadOf(proof.token), isNot(contains('nonce')));
    });

    test('carries the stored nonce without being asked', () {
      final DPoPNonceStore nonces = DPoPNonceStore();
      final DPoPClient client = DPoPClient(pair, nonces: nonces);
      nonces.update(api, <String, String>{'dpop-nonce': 'n-1'});

      final DPoPProof proof = client.createProof(url: api, method: 'GET');

      expect(payloadOf(proof.token)['nonce'], 'n-1');
    });

    test(
      'uses the nonce of the origin being called, not the last one seen',
      () {
        final DPoPNonceStore nonces = DPoPNonceStore();
        final DPoPClient client = DPoPClient(pair, nonces: nonces);
        nonces.update(api, <String, String>{'dpop-nonce': 'api-1'});
        nonces.update(auth, <String, String>{'dpop-nonce': 'auth-1'});

        expect(
          payloadOf(
            client.createProof(url: auth, method: 'POST').token,
          )['nonce'],
          'auth-1',
        );
      },
    );

    test('lets an explicit nonce win over the stored one', () {
      final DPoPNonceStore nonces = DPoPNonceStore();
      final DPoPClient client = DPoPClient(pair, nonces: nonces);
      nonces.update(api, <String, String>{'dpop-nonce': 'stored'});

      final DPoPProof proof = client.createProof(
        url: api,
        method: 'GET',
        nonce: 'explicit',
      );

      expect(payloadOf(proof.token)['nonce'], 'explicit');
    });

    test('a signer client carries the stored nonce too', () async {
      final DPoPNonceStore nonces = DPoPNonceStore();
      final DPoPSignerClient client = DPoPSignerClient(pair, nonces: nonces);
      nonces.update(api, <String, String>{'dpop-nonce': 'n-1'});

      final DPoPProof proof = await client.createProof(url: api, method: 'GET');

      expect(payloadOf(proof.token)['nonce'], 'n-1');
    });

    test('a client with no store behaves as before', () {
      final DPoPClient client = DPoPClient(pair);

      expect(client.nonces, isNull);
      expect(
        payloadOf(client.createProof(url: api, method: 'GET').token),
        isNot(contains('nonce')),
      );
    });
  });
}
