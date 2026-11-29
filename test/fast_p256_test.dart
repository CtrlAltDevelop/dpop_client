// The fast generator exists only to make `k * G` cheaper. Its whole contract
// is that it agrees with pointycastle's own arithmetic, so that is what these
// tests check: the same points, and the same signatures, for scalars chosen
// at random and for the edges a window-based ladder could trip over.
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as jwt;
import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/fast_p256.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/prime256v1.dart';
import 'package:test/test.dart';

import 'golden_key.dart';

/// pointycastle's stock P-256, with the affine generator.
final ECDomainParameters standard = ECCurve_prime256v1();

/// A scalar in `[1, n)` built from [random].
BigInt randomScalar(Random random) {
  BigInt value = BigInt.zero;
  for (int i = 0; i < 8; i++) {
    value = (value << 32) | BigInt.from(random.nextInt(1 << 32));
  }
  final BigInt scalar = value % standard.n;
  return scalar == BigInt.zero ? BigInt.one : scalar;
}

void expectSamePoint(BigInt scalar) {
  final ECPoint expected = (standard.G * scalar)!;
  final ECPoint actual = (fastP256.G * scalar)!;
  expect(
    actual.x!.toBigInteger(),
    expected.x!.toBigInteger(),
    reason: 'x differs for scalar $scalar',
  );
  expect(
    actual.y!.toBigInteger(),
    expected.y!.toBigInteger(),
    reason: 'y differs for scalar $scalar',
  );
}

void main() {
  group('k * G', () {
    test('matches pointycastle for 250 random scalars', () {
      // Seeded, so a failure is reproducible rather than a one-off report.
      final Random random = Random(20260101);
      for (int i = 0; i < 250; i++) {
        expectSamePoint(randomScalar(random));
      }
    });

    test('matches pointycastle at the comb boundaries', () {
      // Small scalars touch only the lowest block, which is the branch that
      // skips leading empty rows, and 255/256/257 straddle a row.
      for (final int scalar in <int>[
        1,
        2,
        3,
        15,
        16,
        17,
        31,
        32,
        255,
        256,
        257,
        4095,
        4096,
      ]) {
        expectSamePoint(BigInt.from(scalar));
      }
    });

    test('matches pointycastle for a single bit in every block', () {
      // One bit per position reaches every block generator on its own, and
      // a pair of bits reaches the entries built from two of them.
      for (int bit = 0; bit < 256; bit++) {
        expectSamePoint(BigInt.one << bit);
      }
      for (int bit = 0; bit < 256; bit += 7) {
        expectSamePoint((BigInt.one << bit) | BigInt.one);
      }
    });

    test('matches pointycastle for a scalar with every bit set', () {
      // Reads table entry 255, the only one built from all eight blocks, on
      // every row.
      expectSamePoint((BigInt.one << 256) - BigInt.one);
    });

    test('reduces a scalar wider than the comb, which is the same point', () {
      // `G` has order `n`, so `(k + n) * G == k * G`. pointycastle does not
      // reduce; the comb does, and has to land in the same place.
      final BigInt k = BigInt.from(123456789);
      expectSamePoint(k);
      final ECPoint wide = (fastP256.G * (k + standard.n))!;
      final ECPoint plain = (standard.G * k)!;
      expect(wide.x!.toBigInteger(), plain.x!.toBigInteger());
      expect(wide.y!.toBigInteger(), plain.y!.toBigInteger());
    });

    test('matches pointycastle at the top of the scalar range', () {
      expectSamePoint(standard.n - BigInt.one);
      expectSamePoint(standard.n - BigInt.two);
      expectSamePoint(standard.n >> 1);
    });

    test('is the point at infinity for zero', () {
      expect((fastP256.G * BigInt.zero)!.isInfinity, isTrue);
    });

    test('refuses a negative scalar', () {
      expect(() => fastP256.G * -BigInt.one, throwsA(isA<ArgumentError>()));
    });

    test('lands on the curve', () {
      // An error in the Jacobian ladder would most likely leave the result
      // off the curve, which the point equality above would catch only
      // because pointycastle is right. Check y^2 == x^3 - 3x + b directly.
      final BigInt p = BigInt.parse(
        'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
        radix: 16,
      );
      final BigInt b = BigInt.parse(
        '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
        radix: 16,
      );
      final Random random = Random(7);
      for (int i = 0; i < 25; i++) {
        final ECPoint point = (fastP256.G * randomScalar(random))!;
        final BigInt x = point.x!.toBigInteger()!;
        final BigInt y = point.y!.toBigInteger()!;
        expect(
          (y * y) % p,
          (x * x * x - BigInt.from(3) * x + b) % p,
          reason: 'point $i is not on P-256',
        );
      }
    });
  });

  group('signatures', () {
    test('are identical to the ones the affine generator produces', () {
      final DPoPKeyPair pair = DPoPKeyPair.fromPrivateKeyPem(
        goldenPrivateKeyPem,
      );
      final Random random = Random(99);
      for (int i = 0; i < 10; i++) {
        final Uint8List message = Uint8List.fromList(
          List<int>.generate(64 + i, (_) => random.nextInt(256)),
        );
        final Uint8List affine = jwt.JWTAlgorithm.ES256.sign(
          jwt.ECPrivateKey.raw(ECPrivateKey(pair.privateKey.d, standard)),
          message,
        );
        final Uint8List fast = jwt.JWTAlgorithm.ES256.sign(
          jwt.ECPrivateKey.raw(ECPrivateKey(pair.privateKey.d, fastP256)),
          message,
        );
        expect(fast, affine, reason: 'signature $i differs');
      }
    });

    test('a generated key derives the same public point either way', () {
      final BigInt d = DPoPKeyPair.generate().privateKey.d!;
      final ECPoint affine = (standard.G * d)!;
      final ECPoint fast = (fastP256.G * d)!;
      expect(fast.x!.toBigInteger(), affine.x!.toBigInteger());
      expect(fast.y!.toBigInteger(), affine.y!.toBigInteger());
    });
  });
}
