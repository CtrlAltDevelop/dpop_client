/// A JWS algorithm this package signs and verifies DPoP proofs with.
///
/// RFC 9449 leaves the algorithm open; ES256 is what servers implement in
/// practice, and ES384 and ES512 are the next steps up for deployments that
/// require a larger curve. All three are ECDSA over a NIST prime curve with the SHA-2 hash
/// the algorithm name states, and all write the signature as the fixed-width
/// `r || s` of RFC 7518 §3.4.
enum DPoPAlgorithm {
  /// ECDSA over P-256 with SHA-256. The default.
  es256('ES256', 'P-256', 32),

  /// ECDSA over P-384 with SHA-384.
  es384('ES384', 'P-384', 48),

  /// ECDSA over P-521 with SHA-512. Note the curve is P-521, not P-512, and
  /// its coordinates are 66 octets, not 64.
  es512('ES512', 'P-521', 66);

  const DPoPAlgorithm(this.jwa, this.curve, this.coordinateBytes);

  /// The JWS `alg` value, as it appears in a proof's header.
  final String jwa;

  /// The JWK `crv` value of this algorithm's curve.
  final String curve;

  /// The octet length of a coordinate, a private scalar, and each half of the
  /// signature.
  final int coordinateBytes;

  /// The length of a signature in the JWS `r || s` form.
  int get signatureLength => coordinateBytes * 2;

  /// The algorithm whose JWS name is [jwa], or `null` for any other,
  /// including `none` and the symmetric ones.
  static DPoPAlgorithm? fromJwa(Object? jwa) {
    for (final DPoPAlgorithm algorithm in values) {
      if (algorithm.jwa == jwa) {
        return algorithm;
      }
    }
    return null;
  }

  /// The algorithm whose curve is the JWK `crv` [curve], or `null`.
  static DPoPAlgorithm? fromCurve(Object? curve) {
    for (final DPoPAlgorithm algorithm in values) {
      if (algorithm.curve == curve) {
        return algorithm;
      }
    }
    return null;
  }
}
