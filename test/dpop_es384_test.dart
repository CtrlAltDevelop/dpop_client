// ES384 over P-384 alongside ES256. The signature vectors are RFC 6979
// Appendix A.2.5 and A.2.6 (message "sample"), which pin the deterministic
// nonce, so a signature that agrees is the signature every conforming
// implementation produces. OpenSSL, which shares no code with this package,
// then verifies what this package signs.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/ec_keys.dart';
import 'package:test/test.dart';

import 'golden_key.dart';

Uint8List hex(String value) => Uint8List.fromList(<int>[
  for (int i = 0; i < value.length; i += 2)
    int.parse(value.substring(i, i + 2), radix: 16),
]);

String toHex(List<int> bytes) =>
    bytes.map((int b) => b.toRadixString(16).padLeft(2, '0')).join();

String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

DPoPKeyPair fromScalar(String curve, String hexScalar) =>
    DPoPKeyPair.fromPrivateJwk(<String, Object?>{
      'kty': 'EC',
      'crv': curve,
      'd': b64(hex(hexScalar)),
    });

Map<String, dynamic> segment(String jwt, int index) =>
    jsonDecode(
          utf8.decode(
            base64Url.decode(base64Url.normalize(jwt.split('.')[index])),
          ),
        )
        as Map<String, dynamic>;

void main() {
  group('RFC 6979 known answers', () {
    final Uint8List sample = Uint8List.fromList(utf8.encode('sample'));

    test('A.2.5 P-256 / SHA-256', () async {
      final DPoPKeyPair key = fromScalar(
        'P-256',
        'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721',
      );
      expect(
        toHex(i2osp(key.publicKey.Q!.x!.toBigInteger()!, 32)).toUpperCase(),
        '60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6',
      );
      final Uint8List signature = await key.sign(sample);
      expect(
        toHex(signature).toUpperCase(),
        'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716'
        'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8',
      );
    });

    test('A.2.6 P-384 / SHA-384', () async {
      final DPoPKeyPair key = fromScalar(
        'P-384',
        '6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8'
            '96D5724E4C70A825F872C9EA60D2EDF5',
      );
      expect(key.algorithm, DPoPAlgorithm.es384);
      expect(
        toHex(i2osp(key.publicKey.Q!.x!.toBigInteger()!, 48)).toUpperCase(),
        'EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64'
        'DEF8F0EA9055866064A254515480BC13',
      );
      final Uint8List signature = await key.sign(sample);
      expect(signature, hasLength(96));
      expect(
        toHex(signature).toUpperCase(),
        '94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C'
        '81A648152E44ACF96E36DD1E80FABE46'
        '99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F'
        'A329C145786E679E7B82C71A38628AC8',
      );
    });
  });

  group('DPoPKeyPair on P-384', () {
    final DPoPKeyPair key = DPoPKeyPair.generate(
      algorithm: DPoPAlgorithm.es384,
    );

    test('defaults to ES256 and reports its algorithm', () {
      expect(DPoPKeyPair.generate().algorithm, DPoPAlgorithm.es256);
      expect(key.algorithm, DPoPAlgorithm.es384);
    });

    test('publishes a P-384 JWK with 48 byte coordinates', () {
      expect(key.jwk['crv'], 'P-384');
      expect(key.jwk['alg'], 'ES384');
      expect(
        base64Url.decode(base64Url.normalize(key.jwk['x']!)),
        hasLength(48),
      );
      expect(
        base64Url.decode(base64Url.normalize(key.jwk['y']!)),
        hasLength(48),
      );
    });

    test('thumbprint is the RFC 7638 hash of the required members', () {
      final String canonical = jsonEncode(<String, String>{
        'crv': 'P-384',
        'kty': 'EC',
        'x': key.jwk['x']!,
        'y': key.jwk['y']!,
      });
      expect(dpopThumbprint(key.jwk), b64(sha256Of(canonical)));
      expect(key.thumbprint, dpopThumbprint(key.jwk));
    });

    test('PEM round trip keeps the key, including a golden P-384 PEM', () {
      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateKeyPem(
        key.privateKeyPem,
      );
      expect(restored.thumbprint, key.thumbprint);
      expect(restored.algorithm, DPoPAlgorithm.es384);
      final DPoPKeyPair golden = DPoPKeyPair.fromPrivateKeyPem(
        p384PrivateKeyPem,
      );
      expect(golden.privateKeyPem.trim(), p384PrivateKeyPem.trim());
      expect(
        DPoPKeyPair.fromPem(
          privateKeyPem: key.privateKeyPem,
          publicKeyPem: key.publicKeyPem,
        ).thumbprint,
        key.thumbprint,
      );
    });

    test('JWK round trip keeps the key', () {
      final DPoPKeyPair restored = DPoPKeyPair.fromPrivateJwk(key.privateJwk);
      expect(restored.thumbprint, key.thumbprint);
      expect(
        base64Url.decode(base64Url.normalize(key.privateJwk['d']!)),
        hasLength(48),
      );
    });

    test('rejects a mixed-curve pair', () {
      final DPoPKeyPair p256 = DPoPKeyPair.generate();
      expect(
        () =>
            DPoPKeyPair(privateKey: p256.privateKey, publicKey: key.publicKey),
        throwsArgumentError,
      );
    });

    test('other curves stay refused', () {
      expect(
        () => DPoPKeyPair.fromPrivateKeyPem(secp256k1PrivateKeyPem),
        throwsFormatException,
      );
      expect(
        () => dpopThumbprint(<String, String>{...key.jwk, 'crv': 'P-256K'}),
        throwsArgumentError,
      );
    });
  });

  group('proofs', () {
    test('DPoPClient signs an ES384 proof that verifies', () {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es384,
      );
      final DPoPProof proof = DPoPClient(key).createProof(
        url: Uri.parse('https://api.example.com/orders'),
        method: 'GET',
      );
      expect(segment(proof.token, 0)['alg'], 'ES384');
      expect(
        base64Url.decode(base64Url.normalize(proof.token.split('.')[2])),
        hasLength(96),
      );
      final DPoPProofValidation result = validateDPoPProof(
        proof.token,
        method: 'GET',
        url: Uri.parse('https://api.example.com/orders'),
      );
      expect(result.isValid, isTrue, reason: result.problems.join(', '));
      expect(result.algorithm, DPoPAlgorithm.es384);
    });

    test('DPoPSignerClient infers ES384 from the signer JWK', () async {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es384,
      );
      final DPoPProof proof = await DPoPSignerClient(key).createProof(
        url: Uri.parse('https://api.example.com/x'),
        method: 'POST',
      );
      expect(segment(proof.token, 0)['alg'], 'ES384');
      expect(proof.thumbprint, key.thumbprint);
    });

    test('a 64 byte signature from a P-384 signer is refused', () async {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es384,
      );
      final DPoPSignerClient client = DPoPSignerClient(_ShortSigner(key));
      expect(
        client.createProof(
          url: Uri.parse('https://a.example/x'),
          method: 'GET',
        ),
        throwsStateError,
      );
    });
  });

  group('independent verification', () {
    final bool hasOpenssl =
        Process.runSync('which', <String>['openssl']).exitCode == 0;

    for (final DPoPAlgorithm algorithm in <DPoPAlgorithm>[
      DPoPAlgorithm.es256,
      DPoPAlgorithm.es384,
    ]) {
      test('${algorithm.jwa} signature verifies under openssl', () async {
        final Directory dir = Directory.systemTemp.createTempSync('dpop_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final DPoPKeyPair key = DPoPKeyPair.generate(algorithm: algorithm);
        final Uint8List message = Uint8List.fromList(utf8.encode('hello dpop'));
        final Uint8List raw = await key.sign(message);
        final int half = raw.length ~/ 2;
        final BigInt r = os2ip(raw.sublist(0, half));
        final BigInt s = os2ip(raw.sublist(half));
        final Uint8List der = _derSignature(r, s);

        File('${dir.path}/pub.pem').writeAsStringSync(key.publicKeyPem);
        File('${dir.path}/msg').writeAsBytesSync(message);
        File('${dir.path}/sig').writeAsBytesSync(der);
        final String digest = algorithm == DPoPAlgorithm.es256
            ? 'sha256'
            : 'sha384';
        final ProcessResult out = Process.runSync('openssl', <String>[
          'dgst',
          '-$digest',
          '-verify',
          '${dir.path}/pub.pem',
          '-signature',
          '${dir.path}/sig',
          '${dir.path}/msg',
        ]);
        expect(out.stdout.toString(), contains('Verified OK'));
      }, skip: hasOpenssl ? false : 'openssl not installed');
    }
  });
}

List<int> sha256Of(String text) =>
    crypto.sha256.convert(utf8.encode(text)).bytes;

/// Signs correctly but returns the wrong width, as a P-256 keystore would.
class _ShortSigner implements DPoPSigner {
  _ShortSigner(this._key);
  final DPoPKeyPair _key;
  @override
  Map<String, String> get publicJwk => _key.publicJwk;
  @override
  Future<Uint8List> sign(Uint8List message) async => Uint8List(64);
}

Uint8List _derSignature(BigInt r, BigInt s) {
  List<int> integer(BigInt v) {
    final List<int> bytes = <int>[];
    BigInt rest = v;
    while (rest > BigInt.zero) {
      bytes.insert(0, (rest & BigInt.from(0xff)).toInt());
      rest >>= 8;
    }
    if (bytes.first & 0x80 != 0) bytes.insert(0, 0);
    return <int>[0x02, bytes.length, ...bytes];
  }

  final List<int> body = <int>[...integer(r), ...integer(s)];
  return Uint8List.fromList(<int>[0x30, body.length, ...body]);
}
