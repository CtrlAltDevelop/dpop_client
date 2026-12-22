import 'dart:typed_data';

import 'dpop_algorithm.dart';
import 'dpop_nonce_store.dart';
import 'dpop_proof.dart';
import 'dpop_server_clock.dart';
import 'dpop_signer.dart';
import 'jwk_thumbprint.dart';
import 'unsigned_proof.dart';

/// Signs DPoP proof JWTs with a [DPoPSigner], so the private key never has to
/// enter Dart memory.
///
/// The counterpart of `DPoPClient` for a key held in a WebCrypto `CryptoKey`
/// or a platform keystore, where signing is asynchronous. The parameters,
/// claims, URL normalisation and `DPoPProof.headers` output are exactly those
/// of `DPoPClient.createProof`; both build the proof with the same code.
///
/// ```dart
/// final client = DPoPSignerClient(keystoreSigner);
///
/// final proof = await client.createProof(
///   url: Uri.parse('https://api.example.com/orders?limit=20'),
///   method: 'POST',
///   accessToken: accessToken,
/// );
///
/// request.headers.addAll(proof.headers());
/// ```
class DPoPSignerClient {
  /// Creates a proof signer backed by [signer].
  ///
  /// Pass [nonces] to have every proof carry the most recent nonce the target
  /// server issued, exactly as `DPoPClient` does.
  const DPoPSignerClient(this.signer, {this.nonces, this.serverClock});

  /// The signer every proof is signed with, and whose public JWK travels in
  /// each proof's JWT header.
  final DPoPSigner signer;

  /// Where the nonce of a proof comes from when the call site passes none,
  /// or `null` if this client was built without one.
  final DPoPNonceStore? nonces;

  /// Dates each proof by the target server's clock when the call site passes
  /// no `issuedAt`, or `null` to use this device's.
  final DPoPServerClock? serverClock;

  /// The signing key's RFC 7638 thumbprint — the `jkt` an authorization
  /// server binds an access token to. Read from `signer.publicJwk` on each
  /// call, and hashed again only when that JWK changes.
  ///
  /// Throws an [ArgumentError] if the signer's JWK is not a public P-256 key.
  String get thumbprint => _thumbprintOf(signer.publicJwk);

  /// Held per signer, outside the instance so the constructor stays `const`.
  static final Expando<(Map<String, String>, String)> _thumbprints =
      Expando<(Map<String, String>, String)>();

  /// The thumbprint of [jwk], hashed again only when the signer's JWK has
  /// changed since the last call.
  String _thumbprintOf(Map<String, String> jwk) {
    final (Map<String, String>, String)? cached = _thumbprints[signer];
    if (cached != null &&
        cached.$1.length == jwk.length &&
        jwk.entries.every(
          (MapEntry<String, String> e) => cached.$1[e.key] == e.value,
        )) {
      return cached.$2;
    }
    final String thumbprint = dpopThumbprint(jwk);
    _thumbprints[signer] = (Map<String, String>.of(jwk), thumbprint);
    return thumbprint;
  }

  /// Signs a proof for one request.
  ///
  /// Takes the same arguments, with the same meaning, as
  /// `DPoPClient.createProof`: [url] is absolute and loses its query, fragment
  /// and userinfo in the `htu` claim (`ws` and `wss` URLs are accepted, and
  /// their default ports dropped, so a WebSocket handshake can carry a proof);
  /// [accessToken] adds `ath`; [nonce] is omitted when null or empty;
  /// [issuedAt] and [jwtId] are for tests, and for applying a server clock
  /// offset to `iat`.
  ///
  /// Failures arrive as a failed future, never a silently unsigned proof: an
  /// [ArgumentError] for a bad [url] or a JWK that is not a public P-256 key,
  /// a [StateError] if the signer returns anything but the `r || s` signature
  /// of its curve's algorithm (64 bytes for P-256, 96 for P-384, 132 for P-521), and whatever the signer itself throws.
  Future<DPoPProof> createProof({
    required Uri url,
    required String method,
    String? accessToken,
    String? nonce,
    DateTime? issuedAt,
    String? jwtId,
  }) async {
    // One read, frozen: the same map must reach the header, the thumbprint
    // and the proof even if the signer hands out a mutable one.
    final Map<String, String> publicJwk = Map<String, String>.unmodifiable(
      signer.publicJwk,
    );
    final String thumbprint = _thumbprintOf(publicJwk);
    // The thumbprint call has already refused any unsupported curve.
    final DPoPAlgorithm algorithm = DPoPAlgorithm.fromCurve(publicJwk['crv'])!;

    final UnsignedProof unsigned = UnsignedProof(
      publicJwk: publicJwk,
      algorithm: algorithm,
      url: url,
      method: method,
      accessToken: accessToken,
      nonce: nonce ?? nonces?.nonceFor(url),
      issuedAt: issuedAt ?? serverClock?.now(url),
      jwtId: jwtId,
    );
    final Uint8List signature = await signer.sign(unsigned.signingBytes);
    return unsigned.complete(signature, thumbprint: thumbprint);
  }
}
