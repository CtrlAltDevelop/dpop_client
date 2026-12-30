import 'dart:typed_data';

import 'dpop_algorithm.dart';
import 'dpop_client_base.dart';
import 'dpop_nonce_store.dart';
import 'dpop_proof.dart';
import 'dpop_signer_client.dart';
import 'jwk_thumbprint.dart';
import 'jws_signature.dart';
import 'unsigned_proof.dart';

/// Extra claims and whole-request sending for a [DPoPClient].
extension DPoPClientRequests on DPoPClient {
  /// [DPoPClient.createProof] with [claims] of your own in the payload, for
  /// servers that sign more than RFC 9449 names (§11.7).
  ///
  /// Every value must be JSON encodable. Throws an [ArgumentError] if
  /// [claims] names `htm`, `htu`, `iat`, `jti`, `ath` or `nonce`.
  DPoPProof createProofWithClaims({
    required Uri url,
    required String method,
    required Map<String, Object> claims,
    String? accessToken,
    String? nonce,
    DateTime? issuedAt,
    String? jwtId,
  }) {
    final UnsignedProof unsigned = UnsignedProof(
      publicJwk: keyPair.jwk,
      algorithm: keyPair.algorithm,
      url: url,
      method: method,
      accessToken: accessToken,
      nonce: nonce ?? nonces?.nonceFor(url),
      issuedAt: issuedAt ?? serverClock?.now(url),
      jwtId: jwtId,
      extraClaims: claims,
    );
    return unsigned.complete(
      signJws(keyPair.privateKey, unsigned.signingBytes),
      thumbprint: keyPair.thumbprint,
    );
  }

  /// Signs a proof, hands its headers to [send], and sends once more with a
  /// fresh proof if the server demanded a nonce.
  ///
  /// The rules are those of [DPoPNonceStore.sendWithRetry], using [nonces] or,
  /// without one, a store that lasts for this call. Every response also
  /// updates [serverClock].
  Future<T> sendRequest<T>({
    required Uri url,
    required String method,
    required Future<T> Function(Map<String, String> headers) send,
    required int Function(T response) statusOf,
    required Map<String, String> Function(T response) headersOf,
    String? accessToken,
  }) {
    final DPoPNonceStore store = nonces ?? DPoPNonceStore();
    return store.sendWithRetry<T>(
      url: url,
      statusOf: statusOf,
      headersOf: headersOf,
      send: () async {
        final DPoPProof proof = createProof(
          url: url,
          method: method,
          accessToken: accessToken,
          nonce: store.nonceFor(url),
        );
        final T response = await send(proof.headers());
        serverClock?.update(url, headersOf(response));
        return response;
      },
    );
  }
}

/// Extra claims and whole-request sending for a [DPoPSignerClient].
extension DPoPSignerClientRequests on DPoPSignerClient {
  /// [DPoPSignerClient.createProof] with [claims] of your own in the payload;
  /// the rules are those of [DPoPClientRequests.createProofWithClaims].
  Future<DPoPProof> createProofWithClaims({
    required Uri url,
    required String method,
    required Map<String, Object> claims,
    String? accessToken,
    String? nonce,
    DateTime? issuedAt,
    String? jwtId,
  }) async {
    final Map<String, String> publicJwk = Map<String, String>.unmodifiable(
      signer.publicJwk,
    );
    final String thumbprint = dpopThumbprint(publicJwk);
    final UnsignedProof unsigned = UnsignedProof(
      publicJwk: publicJwk,
      algorithm: DPoPAlgorithm.fromCurve(publicJwk['crv'])!,
      url: url,
      method: method,
      accessToken: accessToken,
      nonce: nonce ?? nonces?.nonceFor(url),
      issuedAt: issuedAt ?? serverClock?.now(url),
      jwtId: jwtId,
      extraClaims: claims,
    );
    final Uint8List signature = await signer.sign(unsigned.signingBytes);
    return unsigned.complete(signature, thumbprint: thumbprint);
  }

  /// Signs, sends and retries once for a nonce, as
  /// [DPoPClientRequests.sendRequest] does.
  Future<T> sendRequest<T>({
    required Uri url,
    required String method,
    required Future<T> Function(Map<String, String> headers) send,
    required int Function(T response) statusOf,
    required Map<String, String> Function(T response) headersOf,
    String? accessToken,
  }) {
    final DPoPNonceStore store = nonces ?? DPoPNonceStore();
    return store.sendWithRetry<T>(
      url: url,
      statusOf: statusOf,
      headersOf: headersOf,
      send: () async {
        final DPoPProof proof = await createProof(
          url: url,
          method: method,
          accessToken: accessToken,
          nonce: store.nonceFor(url),
        );
        final T response = await send(proof.headers());
        serverClock?.update(url, headersOf(response));
        return response;
      },
    );
  }
}
