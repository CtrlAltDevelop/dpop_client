// ES512 over P-521. The signature vector is RFC 6979 Appendix A.2.7 (message
// "sample", SHA-512), which pins the deterministic nonce. OpenSSL, which
// shares no code with this package, verifies what this package signs and
// signs what this package verifies.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/ec_keys.dart';
import 'package:dpop_client/src/jws_signature.dart';
import 'package:test/test.dart';

import 'golden_key.dart';

Uint8List hex(String value) => Uint8List.fromList(<int>[
  for (int i = 0; i < value.length; i += 2)
    int.parse(value.substring(i, i + 2), radix: 16),
]);

String toHex(List<int> bytes) =>
    bytes.map((int b) => b.toRadixString(16).padLeft(2, '0')).join();

String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Map<String, dynamic> segment(String jwt, int index) =>
    jsonDecode(
          utf8.decode(
            base64Url.decode(base64Url.normalize(jwt.split('.')[index])),
          ),
        )
        as Map<String, dynamic>;

final Uri target = Uri.parse('https://api.example.com/orders');

void main() {
  test('A.2.7 P-521 / SHA-512 known answer', () async {
    final DPoPKeyPair key = DPoPKeyPair.fromPrivateJwk(<String, Object?>{
      'kty': 'EC',
      'crv': 'P-521',
      'd': b64(
        hex(
          '00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75'
          'CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B8'
          '3538',
        ),
      ),
    });
    expect(key.algorithm, DPoPAlgorithm.es512);
    final Uint8List signature = await key.sign(
      Uint8List.fromList(utf8.encode('sample')),
    );
    expect(signature, hasLength(132));
    expect(
      toHex(signature).toUpperCase(),
      '00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5'
      'F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E'
      '377FA'
      '00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF'
      '282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4'
      'A67A',
    );
  });

  group('DPoPKeyPair on P-521', () {
    final DPoPKeyPair key = DPoPKeyPair.generate(
      algorithm: DPoPAlgorithm.es512,
    );

    test('publishes a P-521 JWK with 66 byte coordinates', () {
      expect(key.jwk['crv'], 'P-521');
      expect(key.jwk['alg'], 'ES512');
      for (final String member in <String>['x', 'y']) {
        expect(
          base64Url.decode(base64Url.normalize(key.jwk[member]!)),
          hasLength(66),
        );
      }
      expect(key.thumbprint, dpopThumbprint(key.jwk));
    });

    test('PEM and JWK round trips keep the key', () {
      final DPoPKeyPair fromPem = DPoPKeyPair.fromPrivateKeyPem(
        key.privateKeyPem,
      );
      expect(fromPem.algorithm, DPoPAlgorithm.es512);
      expect(fromPem.thumbprint, key.thumbprint);
      expect(
        DPoPKeyPair.fromPrivateJwk(key.privateJwk).thumbprint,
        key.thumbprint,
      );
      expect(
        DPoPKeyPair.fromPem(
          privateKeyPem: key.privateKeyPem,
          publicKeyPem: key.publicKeyPem,
        ).thumbprint,
        key.thumbprint,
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
  });

  group('proofs', () {
    test('DPoPClient signs an ES512 proof the validator accepts', () {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es512,
      );
      final DPoPProof proof = DPoPClient(
        key,
      ).createProof(url: target, method: 'GET');
      expect(segment(proof.token, 0)['alg'], 'ES512');
      expect(
        base64Url.decode(base64Url.normalize(proof.token.split('.')[2])),
        hasLength(132),
      );
      final DPoPProofValidation result = validateDPoPProof(
        proof.token,
        method: 'GET',
        url: target,
      );
      expect(result.isValid, isTrue, reason: result.problems.join(', '));
      expect(result.algorithm, DPoPAlgorithm.es512);
    });

    test('a tampered ES512 signature is refused', () {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es512,
      );
      final String token = DPoPClient(
        key,
      ).createProof(url: target, method: 'GET').token;
      final List<String> parts = token.split('.');
      final Uint8List sig = Uint8List.fromList(
        base64Url.decode(base64Url.normalize(parts[2])),
      )..[70] ^= 1;
      final DPoPProofValidation result = validateDPoPProof(
        '${parts[0]}.${parts[1]}.${b64(sig)}',
        method: 'GET',
        url: target,
      );
      expect(result.problems, contains(DPoPProofProblem.badSignature));
    });

    test('DPoPSignerClient infers ES512 from the signer JWK', () async {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es512,
      );
      final DPoPProof proof = await DPoPSignerClient(
        key,
      ).createProof(url: target, method: 'POST');
      expect(segment(proof.token, 0)['alg'], 'ES512');
    });

    test('a 96 byte signature from a P-521 signer is refused', () {
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es512,
      );
      expect(
        DPoPSignerClient(
          _FixedWidthSigner(key, 96),
        ).createProof(url: target, method: 'GET'),
        throwsStateError,
      );
    });
  });

  test('another curve is still refused', () {
    expect(
      () => DPoPKeyPair.fromPrivateKeyPem(secp256k1PrivateKeyPem),
      throwsFormatException,
    );
  });

  group('independent verification with openssl', () {
    final bool hasOpenssl =
        Process.runSync('which', <String>['openssl']).exitCode == 0;
    final String skip = hasOpenssl ? '' : 'openssl not installed';

    test('openssl verifies what this package signs', () async {
      final Directory dir = Directory.systemTemp.createTempSync('dpop_');
      addTearDown(() => dir.deleteSync(recursive: true));
      final DPoPKeyPair key = DPoPKeyPair.generate(
        algorithm: DPoPAlgorithm.es512,
      );
      final Uint8List message = Uint8List.fromList(utf8.encode('hello dpop'));
      final Uint8List raw = await key.sign(message);
      File('${dir.path}/pub.pem').writeAsStringSync(key.publicKeyPem);
      File('${dir.path}/msg').writeAsBytesSync(message);
      File('${dir.path}/sig').writeAsBytesSync(_der(raw));
      final ProcessResult out = Process.runSync('openssl', <String>[
        'dgst', '-sha512', '-verify', '${dir.path}/pub.pem', //
        '-signature', '${dir.path}/sig', '${dir.path}/msg',
      ]);
      expect(out.stdout.toString(), contains('Verified OK'));
    }, skip: skip.isEmpty ? false : skip);

    test('this package reads openssl keys and verifies its signatures', () {
      final Directory dir = Directory.systemTemp.createTempSync('dpop_');
      addTearDown(() => dir.deleteSync(recursive: true));
      Process.runSync('openssl', <String>[
        'ecparam', '-name', 'secp521r1', '-genkey', '-noout', //
        '-out', '${dir.path}/k.pem',
      ]);
      final Uint8List message = Uint8List.fromList(utf8.encode('from openssl'));
      File('${dir.path}/msg').writeAsBytesSync(message);
      Process.runSync('openssl', <String>[
        'dgst', '-sha512', '-sign', '${dir.path}/k.pem', //
        '-out', '${dir.path}/sig', '${dir.path}/msg',
      ]);
      final DPoPKeyPair key = DPoPKeyPair.fromPrivateKeyPem(
        File('${dir.path}/k.pem').readAsStringSync(),
      );
      expect(key.algorithm, DPoPAlgorithm.es512);
      final Uint8List raw = _rawFromDer(
        File('${dir.path}/sig').readAsBytesSync(),
        66,
      );
      expect(
        verifyJws(DPoPAlgorithm.es512, key.publicKey, message, raw),
        isTrue,
      );
    }, skip: skip.isEmpty ? false : skip);
  });
}

class _FixedWidthSigner implements DPoPSigner {
  _FixedWidthSigner(this._key, this._width);
  final DPoPKeyPair _key;
  final int _width;
  @override
  Map<String, String> get publicJwk => _key.publicJwk;
  @override
  Future<Uint8List> sign(Uint8List message) async => Uint8List(_width);
}

List<int> _derInt(BigInt v) {
  final List<int> bytes = <int>[];
  BigInt rest = v;
  while (rest > BigInt.zero) {
    bytes.insert(0, (rest & BigInt.from(0xff)).toInt());
    rest >>= 8;
  }
  if (bytes.isEmpty || bytes.first & 0x80 != 0) bytes.insert(0, 0);
  return <int>[0x02, bytes.length, ...bytes];
}

Uint8List _der(Uint8List raw) {
  final int half = raw.length ~/ 2;
  final List<int> body = <int>[
    ..._derInt(os2ip(raw.sublist(0, half))),
    ..._derInt(os2ip(raw.sublist(half))),
  ];
  // P-521 bodies exceed 127 bytes, so the length needs the long form.
  return Uint8List.fromList(<int>[0x30, 0x81, body.length, ...body]);
}

Uint8List _rawFromDer(Uint8List der, int width) {
  int i = der[1] & 0x80 != 0 ? 2 + (der[1] & 0x7f) : 2;
  final List<Uint8List> parts = <Uint8List>[];
  for (int n = 0; n < 2; n++) {
    final int length = der[i + 1];
    final BigInt value = os2ip(der.sublist(i + 2, i + 2 + length));
    parts.add(i2osp(value, width));
    i += 2 + length;
  }
  return Uint8List.fromList(<int>[...parts[0], ...parts[1]]);
}
