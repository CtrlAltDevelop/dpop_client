import 'dart:math';
import 'dart:typed_data';

import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/ec_keys.dart';
import 'package:dpop_client/src/jws_signature.dart';
import 'package:pointycastle/api.dart';
import 'package:pointycastle/digests/sha384.dart';
import 'package:pointycastle/digests/sha512.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:test/test.dart';

void main() {
  for (final DPoPAlgorithm algorithm in <DPoPAlgorithm>[
    DPoPAlgorithm.es384,
    DPoPAlgorithm.es512,
  ]) {
    test('${algorithm.jwa} verdicts match pointycastle', () {
      final ECDomainParameters affine = algorithm == DPoPAlgorithm.es384
          ? ECCurve_secp384r1()
          : ECCurve_secp521r1();
      final ECDomainParameters own = domainFor(algorithm);
      final Random random = Random(1);
      // d = 1 and d = n - 1 make Q = G and -G, the doubling and infinity
      // cases of the final addition.
      final List<BigInt> scalars = <BigInt>[
        BigInt.one,
        own.n - BigInt.one,
        for (int i = 0; i < 2; i++) generateKeyPair(algorithm).privateKey.d!,
      ];
      for (final BigInt d in scalars) {
        final ECPublicKey key = ECPublicKey(own.G * d, own);
        final Uint8List message = Uint8List.fromList(
          List<int>.generate(40, (_) => random.nextInt(256)),
        );
        final Uint8List good = signJws(ECPrivateKey(d, own), message);
        final int half = algorithm.coordinateBytes;
        for (int flip = -1; flip < 3; flip++) {
          final Uint8List signature = Uint8List.fromList(good);
          if (flip >= 0) {
            signature[random.nextInt(signature.length)] ^=
                1 << random.nextInt(8);
          }
          final ECDSASigner reference = ECDSASigner(
            algorithm == DPoPAlgorithm.es384 ? SHA384Digest() : SHA512Digest(),
          )..init(
              false,
              PublicKeyParameter<ECPublicKey>(
                ECPublicKey(
                  affine.curve.decodePoint(key.Q!.getEncoded(false)),
                  affine,
                ),
              ),
            );
          final bool expected = reference.verifySignature(
            message,
            ECSignature(
              os2ip(signature.sublist(0, half)),
              os2ip(signature.sublist(half)),
            ),
          );
          expect(verifyJws(algorithm, key, message, signature), expected);
          expect(expected, flip < 0);
        }
      }
    });
  }
}
