import 'dart:typed_data';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as jwt;
import 'package:pointycastle/ecc/api.dart';

import 'fast_p256.dart';

/// Signs [message] with [key], returning the 64 byte `r || s` form a JWS
/// carries.
///
/// Deterministic (RFC 6979), so equal inputs give equal signatures.
///
/// The key is re-wrapped around [fastP256] rather than signed with as it
/// arrives: the domain parameters decide how `k * G` is multiplied, and a key
/// handed in from outside this package — through the `DPoPKeyPair` constructor
/// — carries pointycastle's affine generator, which is more than twenty times
/// slower for the same signature. The scalar is unchanged, so the signature
/// is too.
///
/// Handing the signer a PEM instead of a parsed key would re-encode and
/// re-parse it on every request, which costs more than the signature itself.
///
/// Internal to the package: not exported from `dpop_client.dart`.
Uint8List signEs256(ECPrivateKey key, Uint8List message) => jwt
    .JWTAlgorithm
    .ES256
    .sign(jwt.ECPrivateKey.raw(ECPrivateKey(key.d, fastP256)), message);
