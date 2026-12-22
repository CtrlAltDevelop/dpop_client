import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/api.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:pointycastle/key_generators/api.dart';
import 'package:pointycastle/key_generators/ec_key_generator.dart';
import 'package:pointycastle/random/fortuna_random.dart';

import 'dpop_algorithm.dart';
import 'fast_p256.dart';

/// P-256 key generation and PEM encoding, built directly on `pointycastle` and
/// `asn1lib`.
///
/// Internal to the package: not exported from `dpop_client.dart`.
///
/// This is deliberately narrow — one curve, two PEM shapes — because that is
/// all a DPoP proof signer needs, and a general-purpose crypto utility library
/// brings an HTTP client, an archive reader and a logger along with it.

/// The octet length of a P-256 field element or private scalar.
const int p256FieldBytes = 32;

/// `id-ecPublicKey`, RFC 5480 §2.1.1.
const String _ecPublicKeyOid = '1.2.840.10045.2.1';

/// `prime256v1`, a.k.a. `secp256r1` and NIST P-256, RFC 5480 §2.1.1.1.
const String _prime256v1Oid = '1.2.840.10045.3.1.7';

/// `secp384r1`, NIST P-384, RFC 5480 §2.1.1.1.
const String _secp384r1Oid = '1.3.132.0.34';

/// `secp521r1`, NIST P-521, RFC 5480 §2.1.1.1.
const String _secp521r1Oid = '1.3.132.0.35';

/// The named-curve OID of [algorithm]'s curve.
String _oidOf(DPoPAlgorithm algorithm) => switch (algorithm) {
      DPoPAlgorithm.es256 => _prime256v1Oid,
      DPoPAlgorithm.es384 => _secp384r1Oid,
      DPoPAlgorithm.es512 => _secp521r1Oid,
    };

const String _beginEcPrivateKey = '-----BEGIN EC PRIVATE KEY-----';
const String _endEcPrivateKey = '-----END EC PRIVATE KEY-----';
const String _beginPrivateKey = '-----BEGIN PRIVATE KEY-----';
const String _endPrivateKey = '-----END PRIVATE KEY-----';
const String _beginPublicKey = '-----BEGIN PUBLIC KEY-----';
const String _endPublicKey = '-----END PUBLIC KEY-----';

/// The context-specific constructed tags in RFC 5915's `ECPrivateKey`.
const int _tagParameters = 0xA0;
const int _tagPublicKey = 0xA1;

/// The P-256 domain parameters.
///
/// Built directly rather than looked up by name through pointycastle's
/// registry, so the curve cannot be missing at runtime, and built **once**:
/// `ECCurve_prime256v1()` decompresses the generator on every call, which is
/// a modular exponentiation nobody needs twice. Its generator multiplies in
/// Jacobian coordinates — see `fast_p256.dart`.
ECDomainParameters p256() => fastP256;

final ECDomainParameters _p384 = jacobianDomain(ECCurve_secp384r1());
final ECDomainParameters _p521 = jacobianDomain(ECCurve_secp521r1());

/// The domain parameters of [algorithm]'s curve. P-256 multiplies through the
/// comb; P-384 and P-521 through a
/// Jacobian double-and-add. All three are otherwise pointycastle's curves.
ECDomainParameters domainFor(DPoPAlgorithm algorithm) => switch (algorithm) {
      DPoPAlgorithm.es256 => p256(),
      DPoPAlgorithm.es384 => _p384,
      DPoPAlgorithm.es512 => _p521,
    };

/// The algorithm whose curve [parameters] describe, or `null` for any other.
///
/// Compared by curve and group order rather than by `domainName`, since a
/// caller may have built the parameters by hand.
DPoPAlgorithm? algorithmOf(ECDomainParameters? parameters) {
  if (parameters == null) {
    return null;
  }
  for (final DPoPAlgorithm algorithm in DPoPAlgorithm.values) {
    final ECDomainParameters expected = domainFor(algorithm);
    if (parameters.curve == expected.curve && parameters.n == expected.n) {
      return algorithm;
    }
  }
  return null;
}

/// Whether [parameters] describe the P-256 curve.
///
/// Compared by curve and group order rather than by `domainName`, since a
/// caller may have built the parameters by hand.
bool isP256(ECDomainParameters? parameters) {
  if (parameters == null) {
    return false;
  }
  final ECDomainParameters expected = p256();
  return parameters.curve == expected.curve && parameters.n == expected.n;
}

/// Generates a P-256 key pair from the platform's secure entropy source.
AsymmetricKeyPair<ECPublicKey, ECPrivateKey> generateP256KeyPair() =>
    generateKeyPair(DPoPAlgorithm.es256);

/// Generates a key pair on [algorithm]'s curve from the platform's secure
/// entropy source.
AsymmetricKeyPair<ECPublicKey, ECPrivateKey> generateKeyPair(
  DPoPAlgorithm algorithm,
) {
  final ECKeyGenerator generator = ECKeyGenerator()
    ..init(
      ParametersWithRandom(
        ECKeyGeneratorParameters(domainFor(algorithm)),
        _seededRandom(),
      ),
    );
  return generator.generateKeyPair();
}

/// A Fortuna instance seeded from `Random.secure()`, which is the OS CSPRNG.
SecureRandom _seededRandom() {
  final Random entropy = Random.secure();
  final Uint8List seed = Uint8List(32);
  for (int i = 0; i < seed.length; i++) {
    seed[i] = entropy.nextInt(256);
  }
  return FortunaRandom()..seed(KeyParameter(seed));
}

/// Encodes [key] as a SEC 1 `EC PRIVATE KEY` PEM, per
/// [RFC 5915](https://www.rfc-editor.org/rfc/rfc5915).
///
/// ```ASN1
/// ECPrivateKey ::= SEQUENCE {
///   version        INTEGER { ecPrivkeyVer1(1) },
///   privateKey     OCTET STRING,
///   parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
///   publicKey  [1] BIT STRING OPTIONAL
/// }
/// ```
String encodeEcPrivateKeyToPem(ECPrivateKey key) => _wrapPem(
      _beginEcPrivateKey,
      _endEcPrivateKey,
      _sec1Of(key).$2.encodedBytes,
    );

/// Encodes [key] as a PKCS#8 `PRIVATE KEY` PEM (RFC 5958), the SEC 1
/// structure inside an OCTET STRING.
String encodeEcPrivateKeyToPkcs8Pem(ECPrivateKey key) {
  final (DPoPAlgorithm curve, ASN1Sequence sec1) = _sec1Of(key);
  final ASN1Sequence outer = ASN1Sequence()
    ..add(ASN1Integer(BigInt.zero))
    ..add(_algorithmIdentifier(curve))
    ..add(ASN1OctetString(sec1.encodedBytes));
  return _wrapPem(_beginPrivateKey, _endPrivateKey, outer.encodedBytes);
}

(DPoPAlgorithm, ASN1Sequence) _sec1Of(ECPrivateKey key) {
  final ECDomainParameters? parameters = key.parameters;
  final BigInt? d = key.d;
  final DPoPAlgorithm? algorithm = algorithmOf(parameters);
  if (parameters == null || d == null || algorithm == null) {
    throw ArgumentError.value(
      key,
      'key',
      'EC private key is incomplete or not on P-256, P-384 or P-521',
    );
  }

  final ASN1Sequence namedCurve = ASN1Sequence(tag: _tagParameters)
    ..add(ASN1ObjectIdentifier.fromComponentString(_oidOf(algorithm)));
  final ASN1Sequence publicKey = ASN1Sequence(tag: _tagPublicKey)
    ..add(ASN1BitString(_encodePoint(parameters.G * d)));

  final ASN1Sequence outer = ASN1Sequence()
    ..add(ASN1Integer(BigInt.one))
    // RFC 5915 §3 fixes this OCTET STRING at the curve's octet length. A
    // minimal-length encoding — which is what a scalar with a leading zero
    // byte produces, roughly one key in 256 — is not conformant, and strict
    // parsers reject the PEM.
    ..add(ASN1OctetString(i2osp(d, algorithm.coordinateBytes)))
    ..add(namedCurve)
    ..add(publicKey);

  return (algorithm, outer);
}

ASN1Sequence _algorithmIdentifier(DPoPAlgorithm curve) => ASN1Sequence()
  ..add(ASN1ObjectIdentifier.fromComponentString(_ecPublicKeyOid))
  ..add(ASN1ObjectIdentifier.fromComponentString(_oidOf(curve)));

/// Encodes [key] as an SPKI `PUBLIC KEY` PEM, per
/// [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480).
String encodeEcPublicKeyToPem(ECPublicKey key) {
  final DPoPAlgorithm? curve = algorithmOf(key.parameters);
  if (curve == null) {
    throw ArgumentError.value(
      key,
      'key',
      'EC key is not on P-256, P-384 or P-521',
    );
  }
  final ASN1Sequence outer = ASN1Sequence()
    ..add(_algorithmIdentifier(curve))
    ..add(ASN1BitString(_encodePoint(key.Q)));

  return _wrapPem(_beginPublicKey, _endPublicKey, outer.encodedBytes);
}

/// Decodes a P-256, P-384 or P-521 private key from a SEC 1 or PKCS#8 PEM.
///
/// Throws a [FormatException] if [pem] is not a readable EC private key on
/// one of those curves.
ECPrivateKey decodeEcPrivateKeyFromPem(String pem) {
  final ASN1Sequence top = _parseSequence(_derFromPem(pem));

  // PKCS#8 wraps the SEC 1 structure in an OCTET STRING:
  //   PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, OCTET STRING }
  final ASN1Sequence sec1;
  DPoPAlgorithm? declared;
  if (pem.contains(_beginPrivateKey)) {
    declared = _requireSupported(
      _algorithmCurveOid(top, 1),
      'PKCS#8 AlgorithmIdentifier',
    );
    sec1 = _parseSequence(_octetsAt(top, 2, 'PKCS#8 privateKey'));
  } else {
    sec1 = top;
  }

  // RFC 5915 makes `parameters [0]` optional; check it when it is there.
  if (sec1.elements.length > 2 && sec1.elements[2].tag == _tagParameters) {
    declared = _requireSupported(
      _taggedOid(sec1.elements[2]),
      'SEC 1 parameters',
    );
  }

  final Uint8List scalarOctets = _octetsAt(sec1, 1, 'SEC 1 privateKey');
  // With no declared curve, the octet length is all there is to go on, and
  // it is fixed by RFC 5915 §3: a 48 octet scalar is not a P-256 one.
  final DPoPAlgorithm algorithm =
      declared ?? _algorithmByScalarLength(scalarOctets.length);
  final BigInt d = os2ip(scalarOctets);
  final ECDomainParameters parameters = domainFor(algorithm);
  if (d == BigInt.zero || d >= parameters.n) {
    throw FormatException(
      'EC private scalar is out of range for ${algorithm.curve}.',
    );
  }
  return ECPrivateKey(d, parameters);
}

/// Decodes a P-256, P-384 or P-521 public key from an SPKI PEM.
///
/// Throws a [FormatException] if [pem] is not a readable EC public key on
/// one of those curves.
ECPublicKey decodeEcPublicKeyFromPem(String pem) {
  final ASN1Sequence top = _parseSequence(_derFromPem(pem));
  if (top.elements.length < 2) {
    throw const FormatException('SPKI structure is truncated.');
  }
  final DPoPAlgorithm algorithm = _requireSupported(
    _algorithmCurveOid(top, 0),
    'SPKI AlgorithmIdentifier',
  );

  final ASN1Object bits = top.elements[1];
  if (bits is! ASN1BitString) {
    throw const FormatException('SPKI subjectPublicKey is not a BIT STRING.');
  }

  final ECDomainParameters parameters = domainFor(algorithm);
  final ECPoint? q = _decodePoint(parameters, bits.stringValue);
  if (q == null) {
    throw FormatException(
      'SPKI point is not a valid ${algorithm.curve} point.',
    );
  }
  return ECPublicKey(q, parameters);
}

/// Converts [value] to exactly [outLen] octets, big-endian and left-padded,
/// per RFC 3447's I2OSP.
///
/// Unlike a minimal-length encoding, the width is fixed: JOSE coordinates and
/// SEC 1 scalars are both defined as fixed-width fields.
Uint8List i2osp(BigInt value, int outLen) {
  if (value.isNegative) {
    throw ArgumentError.value(value, 'value', 'must not be negative');
  }
  final Uint8List out = Uint8List(outLen);
  BigInt remaining = value;
  for (int i = outLen - 1; i >= 0; i--) {
    out[i] = (remaining & BigInt.from(0xff)).toInt();
    remaining >>= 8;
  }
  if (remaining != BigInt.zero) {
    throw ArgumentError.value(value, 'value', 'does not fit in $outLen octets');
  }
  return out;
}

DPoPAlgorithm _algorithmByScalarLength(int octets) {
  for (final DPoPAlgorithm algorithm in DPoPAlgorithm.values) {
    if (octets <= algorithm.coordinateBytes) {
      return algorithm;
    }
  }
  throw FormatException('EC private scalar of $octets octets is too long.');
}

/// The algorithm of the curve named by [oid], rejecting any curve but P-256,
/// P-384 and P-521 rather than reinterpreting another curve's scalar or point
/// against the wrong parameters and failing later as a bad signature.
DPoPAlgorithm _requireSupported(String? oid, String where) {
  for (final DPoPAlgorithm algorithm in DPoPAlgorithm.values) {
    if (_oidOf(algorithm) == oid) {
      return algorithm;
    }
  }
  throw FormatException(
    'Unsupported curve in $where: ${oid ?? 'unreadable'}. This package '
    'signs DPoP proofs on P-256 (ES256), P-384 (ES384) and P-521 (ES512) only.',
  );
}

/// The named-curve OID from an `AlgorithmIdentifier` SEQUENCE at [index]:
/// `SEQUENCE { OID id-ecPublicKey, OID namedCurve }`.
String? _algorithmCurveOid(ASN1Sequence container, int index) {
  if (container.elements.length <= index) {
    return null;
  }
  final ASN1Object algorithm = container.elements[index];
  if (algorithm is! ASN1Sequence || algorithm.elements.length < 2) {
    return null;
  }
  final ASN1Object curve = algorithm.elements[1];
  return curve is ASN1ObjectIdentifier ? curve.identifier : null;
}

/// The OID inside a context-specific constructed element, whose content
/// `asn1lib` leaves unparsed.
String? _taggedOid(ASN1Object tagged) {
  try {
    final ASN1Object inner = ASN1Parser(tagged.valueBytes()).nextObject();
    return inner is ASN1ObjectIdentifier ? inner.identifier : null;
  } on Object {
    return null;
  }
}

/// The integer [bytes] encodes, big-endian, per RFC 3447's OS2IP.
BigInt os2ip(List<int> bytes) {
  BigInt value = BigInt.zero;
  for (final int byte in bytes) {
    value = (value << 8) | BigInt.from(byte);
  }
  return value;
}

/// The uncompressed SEC 1 encoding of [point]: `0x04 || X || Y`.
Uint8List _encodePoint(ECPoint? point) {
  final Uint8List? encoded = point?.getEncoded(false);
  if (encoded == null) {
    throw ArgumentError.value(point, 'point', 'EC point is missing');
  }
  return encoded;
}

ECPoint? _decodePoint(ECDomainParameters parameters, List<int> encoded) {
  try {
    return parameters.curve.decodePoint(encoded);
  } on Object {
    return null;
  }
}

ASN1Sequence _parseSequence(Uint8List der) {
  final ASN1Object object;
  try {
    object = ASN1Parser(der).nextObject();
  } on Object catch (error) {
    throw FormatException('Not a readable DER structure: $error');
  }
  if (object is! ASN1Sequence) {
    throw const FormatException('DER structure is not a SEQUENCE.');
  }
  return object;
}

Uint8List _octetsAt(ASN1Sequence sequence, int index, String what) {
  if (sequence.elements.length <= index) {
    throw FormatException('$what is missing.');
  }
  final ASN1Object element = sequence.elements[index];
  if (element is! ASN1OctetString) {
    throw FormatException('$what is not an OCTET STRING.');
  }
  return Uint8List.fromList(element.octets);
}

String _wrapPem(String begin, String end, Uint8List der) {
  final String body = base64.encode(der);
  final List<String> lines = <String>[
    for (int i = 0; i < body.length; i += 64)
      body.substring(i, min(i + 64, body.length)),
  ];
  return '$begin\n${lines.join('\n')}\n$end';
}

/// One `-----BEGIN X-----` … `-----END X-----` block of a PEM bundle.
final RegExp _pemBlock = RegExp(
  r'-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----',
  dotAll: true,
);

Uint8List _derFromPem(String pem) {
  // `openssl ecparam -genkey` writes an `EC PARAMETERS` block ahead of the
  // key. Joining both bodies is not valid base64, so read the first block
  // that is not the parameters one.
  String text = pem;
  for (final RegExpMatch block in _pemBlock.allMatches(pem)) {
    if (block[1] != 'EC PARAMETERS') {
      text = block[2]!;
      break;
    }
  }
  final String body = text
      .split(RegExp(r'\r?\n'))
      .where(
        (String line) => !line.startsWith('-----') && line.trim().isNotEmpty,
      )
      .join();
  if (body.isEmpty) {
    throw const FormatException('PEM carries no base64 body.');
  }
  try {
    return base64.decode(body);
  } on FormatException catch (error) {
    throw FormatException('PEM body is not valid base64: ${error.message}');
  }
}
