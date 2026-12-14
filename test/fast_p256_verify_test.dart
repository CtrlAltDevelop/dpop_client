// The fast verifier must agree with pointycastle's ECDSASigner on every
// verdict: accepts what it accepts, and rejects what it rejects.
import 'dart:math';
import 'dart:typed_data';

import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/ec_keys.dart';
import 'package:dpop_client/src/fast_p256.dart';
import 'package:pointycastle/api.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/prime256v1.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:test/test.dart';

final ECDomainParameters standard = ECCurve_prime256v1();

bool reference(ECPublicKey key, Uint8List message, BigInt r, BigInt s) {
  final ECPublicKey stock = ECPublicKey(
    standard.curve.createPoint(
      key.Q!.x!.toBigInteger()!,
      key.Q!.y!.toBigInteger()!,
    ),
    standard,
  );
  final ECDSASigner verifier = ECDSASigner(SHA256Digest())
    ..init(false, PublicKeyParameter<ECPublicKey>(stock));
  return verifier.verifySignature(message, ECSignature(r, s));
}

void main() {
  final Random random = Random(7);

  test('agrees with pointycastle on 60 good signatures', () async {
    for (int i = 0; i < 60; i++) {
      final DPoPKeyPair key = DPoPKeyPair.generate();
      final Uint8List message = Uint8List.fromList(
        List<int>.generate(40, (_) => random.nextInt(256)),
      );
      final Uint8List sig = await key.sign(message);
      final BigInt r = os2ip(sig.sublist(0, 32));
      final BigInt s = os2ip(sig.sublist(32));
      expect(reference(key.publicKey, message, r, s), isTrue);
      expect(verifyP256(key.publicKey, message, r, s), isTrue);
    }
  });

  test('agrees on corrupted signatures and messages', () async {
    final DPoPKeyPair key = DPoPKeyPair.generate();
    final Uint8List message = Uint8List.fromList(<int>[1, 2, 3]);
    final Uint8List sig = await key.sign(message);
    final BigInt r = os2ip(sig.sublist(0, 32));
    final BigInt s = os2ip(sig.sublist(32));
    final BigInt n = standard.n;
    final List<(Uint8List, BigInt, BigInt)> cases =
        <(Uint8List, BigInt, BigInt)>[
          (Uint8List.fromList(<int>[1, 2, 4]), r, s),
          (message, r + BigInt.one, s),
          (message, r, s + BigInt.one),
          (message, s, r),
          (message, BigInt.zero, s),
          (message, r, BigInt.zero),
          (message, n, s),
          (message, r, n),
          (message, r + n, s),
        ];
    for (final (Uint8List m, BigInt cr, BigInt cs) in cases) {
      expect(verifyP256(key.publicKey, m, cr, cs), isFalse, reason: '$cr $cs');
    }
  });

  test(
    'multiplyPoint agrees with pointycastle for random scalars and points',
    () {
      for (int i = 0; i < 40; i++) {
        final DPoPKeyPair pair = DPoPKeyPair.generate();
        BigInt k = BigInt.zero;
        for (int j = 0; j < 8; j++) {
          k = (k << 32) | BigInt.from(random.nextInt(1 << 32));
        }
        k = k % standard.n;
        if (k == BigInt.zero) k = BigInt.one;
        final ECPoint base = standard.curve.createPoint(
          pair.publicKey.Q!.x!.toBigInteger()!,
          pair.publicKey.Q!.y!.toBigInteger()!,
        );
        final ECPoint expected = (base * k)!;
        final ECPoint actual = multiplyPoint(pair.publicKey.Q!, k)!;
        expect(actual.x!.toBigInteger(), expected.x!.toBigInteger());
        expect(actual.y!.toBigInteger(), expected.y!.toBigInteger());
      }
    },
  );

  test('multiplyPoint handles 1, n-1 and n', () {
    final DPoPKeyPair pair = DPoPKeyPair.generate();
    final ECPoint q = pair.publicKey.Q!;
    expect(
      multiplyPoint(q, BigInt.one)!.x!.toBigInteger(),
      q.x!.toBigInteger(),
    );
    final ECPoint negated = multiplyPoint(q, standard.n - BigInt.one)!;
    expect(negated.x!.toBigInteger(), q.x!.toBigInteger());
    expect(negated.y!.toBigInteger(), isNot(q.y!.toBigInteger()));
    expect(multiplyPoint(q, standard.n), isNull);
  });
}
