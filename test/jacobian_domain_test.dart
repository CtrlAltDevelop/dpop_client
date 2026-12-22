import 'dart:math';

import 'package:dpop_client/dpop_client.dart';
import 'package:dpop_client/src/ec_keys.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:test/test.dart';

void main() {
  final Random random = Random(7);

  for (final (DPoPAlgorithm algorithm, ECDomainParameters standard)
      in <(DPoPAlgorithm, ECDomainParameters)>[
        (DPoPAlgorithm.es384, ECCurve_secp384r1()),
        (DPoPAlgorithm.es512, ECCurve_secp521r1()),
      ]) {
    test('${algorithm.curve} k*G matches pointycastle', () {
      final BigInt n = standard.n;
      final List<BigInt> scalars = <BigInt>[
        BigInt.zero,
        BigInt.one,
        BigInt.two,
        n - BigInt.one,
        n,
        n + BigInt.one,
        for (int i = 0; i < 12; i++)
          List<int>.generate(
                algorithm.coordinateBytes,
                (_) => random.nextInt(256),
              ).fold(
                BigInt.zero,
                (BigInt a, int b) => (a << 8) | BigInt.from(b),
              ) %
              n,
      ];
      for (final BigInt k in scalars) {
        expect(domainFor(algorithm).G * k, standard.G * k, reason: '$k');
      }
    });
  }

  test('the signer thumbprint cache follows a changed JWK', () {
    final DPoPKeyPair a = DPoPKeyPair.generate();
    final DPoPKeyPair b = DPoPKeyPair.generate();
    final _Swappable signer = _Swappable(a);
    final DPoPSignerClient client = DPoPSignerClient(signer);
    expect(client.thumbprint, a.thumbprint);
    signer.key = b;
    expect(client.thumbprint, b.thumbprint);
  });
}

class _Swappable implements DPoPSigner {
  _Swappable(this.key);
  DPoPKeyPair key;

  @override
  Map<String, String> get publicJwk => key.publicJwk;

  @override
  Never sign(Object message) => throw UnimplementedError();
}
