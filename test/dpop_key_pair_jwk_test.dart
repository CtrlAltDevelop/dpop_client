import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

import 'golden_key.dart';

/// The golden fixture's private JWK, the shape `crypto.subtle.exportKey`
/// hands back — extra members and all.
Map<String, Object?> webCryptoExport(DPoPKeyPair pair) => <String, Object?>{
      'crv': 'P-256',
      'd': pair.privateJwk['d'],
      'ext': true,
      'key_ops': <String>['sign'],
      'kty': 'EC',
      'x': pair.jwk['x'],
      'y': pair.jwk['y'],
    };

void main() {
  final DPoPKeyPair golden = DPoPKeyPair.fromPrivateKeyPem(goldenPrivateKeyPem);

  group('privateJwk', () {
    test('is the public JWK plus the private scalar', () {
      expect(golden.privateJwk, <String, String>{
        ...golden.jwk,
        'd': golden.privateJwk['d']!,
      });
      expect(golden.privateJwk['x'], goldenX);
      expect(golden.privateJwk['y'], goldenY);
    });

    test('writes d fixed-width, as RFC 7518 requires', () {
      // 32 octets, unpadded base64url: no `=`, and never the shorter
      // minimal-length encoding a leading zero byte would give.
      final String d = golden.privateJwk['d']!;
      expect(base64Url.decode(base64Url.normalize(d)), hasLength(32));
      expect(d, isNot(contains('=')));
    });

    test('is unmodifiable, since it is derived state', () {
      expect(() => golden.privateJwk['d'] = 'tampered', throwsUnsupportedError);
    });

    test('is not accepted by dpopThumbprint', () {
      // The guard that says a private key has reached code that only ever
      // wanted the public half.
      expect(
        () => dpopThumbprint(golden.privateJwk),
        throwsA(isA<ArgumentError>()),
      );
    });
  });

  group('fromPrivateJwk', () {
    test('round-trips a generated key', () {
      final DPoPKeyPair original = DPoPKeyPair.generate();

      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateJwk(
        original.privateJwk,
      );

      expect(restored.thumbprint, original.thumbprint);
      expect(restored.privateKeyPem, original.privateKeyPem);
      expect(restored.publicKeyPem, original.publicKeyPem);
      expect(restored.jwk, original.jwk);
    });

    test('round-trips through JSON, which is the point of it', () {
      final String stored = jsonEncode(golden.privateJwk);

      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateJwk(
        jsonDecode(stored) as Map<String, dynamic>,
      );

      expect(restored.thumbprint, goldenThumbprint);
    });

    test('agrees with the PEM the same key came from', () {
      final DPoPKeyPair fromJwk = DPoPKeyPair.fromPrivateJwk(golden.privateJwk);

      expect(fromJwk.privateKeyPem, goldenPrivateKeyPem);
      expect(fromJwk.publicKeyPem, goldenPublicKeyPem);
    });

    test('signs the proofs the PEM-loaded key signs', () {
      final DPoPKeyPair fromJwk = DPoPKeyPair.fromPrivateJwk(golden.privateJwk);
      final Uri url = Uri.parse('https://api.example.com/v1/orders');
      final DateTime issuedAt = DateTime.utc(2026, 11, 29, 12);

      String proofOf(DPoPKeyPair pair) => DPoPClient(pair)
          .createProof(
            url: url,
            method: 'POST',
            accessToken: 'a.token',
            issuedAt: issuedAt,
            jwtId: 'fixed-jti',
          )
          .token;

      expect(proofOf(fromJwk), proofOf(golden));
    });

    test('takes a WebCrypto export as it arrives', () {
      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateJwk(
        webCryptoExport(golden),
      );

      expect(restored.thumbprint, goldenThumbprint);
    });

    test('derives the public half when x and y are absent', () {
      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateJwk(<String, Object?>{
        'kty': 'EC',
        'crv': 'P-256',
        'd': golden.privateJwk['d'],
      });

      expect(restored.jwk['x'], goldenX);
      expect(restored.jwk['y'], goldenY);
    });

    test('reads a d written minimal-length rather than fixed-width', () {
      // One scalar in 256 has a leading zero octet, and an encoder that
      // trims it produces 31 octets. Strictly non-conformant, read anyway.
      final DPoPKeyPair pair = DPoPKeyPair.fromPrivateJwk(<String, Object?>{
        'kty': 'EC',
        'crv': 'P-256',
        'd': base64Url.encode(<int>[1, 2, 3]).replaceAll('=', ''),
      });

      expect(pair.privateKey.d, BigInt.from(0x010203));
    });

    test('refuses a JWK with no d, which is a public key', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(golden.jwk),
        throwsA(
          isA<FormatException>().having(
            (FormatException e) => e.message,
            'message',
            contains('public key'),
          ),
        ),
      );
    });

    test('refuses another curve', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'EC',
          'crv': 'P-256K',
          'd': golden.privateJwk['d'],
        }),
        throwsFormatException,
      );
    });

    test('refuses another key type', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'OKP',
          'crv': 'Ed25519',
          'd': golden.privateJwk['d'],
        }),
        throwsFormatException,
      );
    });

    test('refuses a d that is not base64url', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'EC',
          'crv': 'P-256',
          'd': 'not base64!',
        }),
        throwsFormatException,
      );
    });

    test('refuses a d wider than the curve', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'EC',
          'crv': 'P-256',
          'd': base64Url.encode(List<int>.filled(33, 7)).replaceAll('=', ''),
        }),
        throwsFormatException,
      );
    });

    test('refuses a zero scalar', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'EC',
          'crv': 'P-256',
          'd': base64Url.encode(List<int>.filled(32, 0)).replaceAll('=', ''),
        }),
        throwsFormatException,
      );
    });

    test('refuses a member that is not a string', () {
      expect(
        () => DPoPKeyPair.fromPrivateJwk(<String, Object?>{
          'kty': 'EC',
          'crv': 'P-256',
          'd': <String, String>{'nested': 'object'},
        }),
        throwsFormatException,
      );
    });

    test('refuses coordinates that do not belong to d', () {
      final Map<String, String> tampered = Map<String, String>.of(
        golden.privateJwk,
      )..['x'] = DPoPKeyPair.generate().jwk['x']!;

      expect(
        () => DPoPKeyPair.fromPrivateJwk(tampered),
        throwsA(isA<ArgumentError>()),
      );
    });
  });
}
