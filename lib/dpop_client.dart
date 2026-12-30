/// DPoP proof JWTs for Dart, as specified by
/// [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449).
///
/// DPoP binds an access token to a key pair the client holds, so a stolen
/// bearer token is useless without the private key. Each request carries a
/// short-lived JWT — the *proof* — signed by that key and covering the
/// request's method and URI.
///
/// Generate a key pair once, persist it — as a PEM, or as a JWK with
/// `privateJwk` — and create a proof per request:
///
/// ```dart
/// final keyPair = DPoPKeyPair.generate();
/// await storage.write('dpop_key', keyPair.privateKeyPem);
///
/// final client = DPoPClient(keyPair);
/// final proof = client.createProof(
///   url: Uri.parse('https://api.example.com/orders?limit=20'),
///   method: 'POST',
///   accessToken: accessToken,
/// );
///
/// request.headers.addAll(proof.headers());
/// ```
/// A key the app cannot read — a WebCrypto `CryptoKey`, a platform keystore —
/// signs through a `DPoPSigner` and `DPoPSignerClient` instead.
library;

export 'src/dpop_algorithm.dart';
export 'src/dpop_async_replay.dart';
export 'src/dpop_challenge.dart';
export 'src/dpop_client_base.dart';
export 'src/dpop_client_extensions.dart';
export 'src/dpop_issuer_keys.dart';
export 'src/dpop_key_pair.dart';
export 'src/dpop_key_rotator.dart';
export 'src/dpop_key_storage.dart';
export 'src/dpop_nonce_issuer.dart';
export 'src/dpop_nonce_store.dart';
export 'src/dpop_proof.dart';
export 'src/dpop_proof_validator.dart';
export 'src/dpop_replay_store.dart';
export 'src/dpop_request_validator.dart';
export 'src/dpop_server_clock.dart';
export 'src/dpop_signer.dart';
export 'src/dpop_signer_client.dart';
export 'src/dpop_signer_rotator.dart';
export 'src/dpop_token_response.dart';
export 'src/dpop_warm_up.dart';
export 'src/jwk_thumbprint.dart';
