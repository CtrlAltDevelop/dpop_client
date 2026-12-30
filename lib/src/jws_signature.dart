import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/digests/sha384.dart';
import 'package:pointycastle/digests/sha512.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/macs/hmac.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';

import 'dpop_algorithm.dart';
import 'ec_keys.dart';
import 'es256.dart';
import 'fast_p256.dart';

/// SHA-384's and SHA-512's block size in bytes, which RFC 6979 §3.2 needs for
/// its HMAC.
const int _sha2LargeBlockBytes = 128;

/// Signs [message] with [key] in the JWS `r || s` form of whichever algorithm
/// the key's curve belongs to: ES256 for P-256, ES384 for P-384.
///
/// Both are deterministic (RFC 6979), so equal inputs give equal signatures.
///
/// Internal to the package: not exported from `dpop_client.dart`.
Uint8List signJws(ECPrivateKey key, Uint8List message) {
  final DPoPAlgorithm? algorithm = algorithmOf(key.parameters);
  switch (algorithm) {
    case DPoPAlgorithm.es256:
      return signEs256(key, message);
    case DPoPAlgorithm.es384:
      return _signDeterministic(key, message, SHA384Digest(), algorithm!);
    case DPoPAlgorithm.es512:
      return _signDeterministic(key, message, SHA512Digest(), algorithm!);
    case null:
      throw ArgumentError.value(key, 'key', 'is not a P-256 or P-384 key');
  }
}

Uint8List _signDeterministic(
  ECPrivateKey key,
  Uint8List message,
  Digest digest,
  DPoPAlgorithm algorithm,
) {
  final int width = algorithm.coordinateBytes;
  final ECDSASigner signer =
      ECDSASigner(digest, HMac(digest, _sha2LargeBlockBytes))
        ..init(
          true,
          // Re-wrapped, as in signEs256: a key handed in from outside carries
          // pointycastle's affine generator.
          PrivateKeyParameter<ECPrivateKey>(
            ECPrivateKey(key.d, domainFor(algorithm)),
          ),
        );
  final ECSignature signature =
      signer.generateSignature(message) as ECSignature;
  return Uint8List.fromList(<int>[
    ...i2osp(signature.r, width),
    ...i2osp(signature.s, width),
  ]);
}

/// Whether [signature], the JWS `r || s` form, is a valid [algorithm]
/// signature of [message] under [key].
///
/// Never throws for a bad signature: a wrong length, a zero or out-of-range
/// half and a signature that simply does not verify are all `false`.
///
/// Internal to the package: not exported from `dpop_client.dart`.
bool verifyJws(
  DPoPAlgorithm algorithm,
  ECPublicKey key,
  Uint8List message,
  Uint8List signature,
) {
  if (signature.length != algorithm.signatureLength ||
      algorithmOf(key.parameters) != algorithm) {
    return false;
  }
  final int half = algorithm.coordinateBytes;
  final BigInt r = os2ip(signature.sublist(0, half));
  final BigInt s = os2ip(signature.sublist(half));
  switch (algorithm) {
    case DPoPAlgorithm.es256:
      return verifyP256(key, message, r, s);
    case DPoPAlgorithm.es384:
      return _verifyLarge(algorithm, key, SHA384Digest(), message, r, s);
    case DPoPAlgorithm.es512:
      return _verifyLarge(algorithm, key, SHA512Digest(), message, r, s);
  }
}

bool _verifyLarge(
  DPoPAlgorithm algorithm,
  ECPublicKey key,
  Digest digest,
  Uint8List message,
  BigInt r,
  BigInt s,
) {
  final ECPoint? q = key.Q;
  return q != null &&
      verifyJacobian(domainFor(algorithm), q, digest.process(message), r, s);
}
