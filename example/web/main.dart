// The demo at https://ctrlaltdev.me/dpop_client/, compiled with
// `dart compile js`. The package is pure Dart, so the browser runs the same
// code a server or a Flutter app would.
//
// Only the crypto lives here. The page does its own DOM work in plain
// JavaScript, which keeps this file to the three calls worth demonstrating
// and the demo free of a web UI framework.
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:dpop_client/dpop_client.dart';

/// Nonces the "server" has issued, so the demo shows the store working the
/// way a real client would hold one for a session.
final DPoPNonceStore nonces = DPoPNonceStore();

/// The last PEM read, and the pair built from it. A real client holds its key
/// pair for the session; re-reading the PEM per proof would both waste a
/// scalar multiplication and make the timing shown below a lie.
String? _cachedPem;
DPoPKeyPair? _cachedPair;

DPoPKeyPair _keyPairFor(String stored) {
  final DPoPKeyPair? cached = _cachedPair;
  if (cached != null && _cachedPem == stored) {
    return cached;
  }
  // Both storage forms, told apart the way any caller would: JSON starts
  // with a brace, a PEM does not.
  final String text = stored.trim();
  final DPoPKeyPair pair = text.startsWith('{')
      ? DPoPKeyPair.fromPrivateJwk(jsonDecode(text) as Map<String, dynamic>)
      : DPoPKeyPair.fromPrivateKeyPem(text);
  _cachedPem = stored;
  _cachedPair = pair;
  return pair;
}

void main() {
  globalContext
    ..setProperty('dpopGenerateKey'.toJS, _generateKey.toJS)
    ..setProperty('dpopCreateProof'.toJS, _createProof.toJS)
    ..setProperty('dpopIssueNonce'.toJS, _issueNonce.toJS)
    ..setProperty('dpopReady'.toJS, true.toJS);
  // The page waits for this, so it cannot offer buttons that do nothing
  // while the script is still loading.
  globalContext.callMethod('dpopOnReady'.toJS);
}

/// A fresh P-256 pair, as `DPoPKeyPair.generate()` makes it.
String _generateKey() {
  final DPoPKeyPair pair = DPoPKeyPair.generate();
  return jsonEncode(<String, Object>{
    'privateKeyPem': pair.privateKeyPem,
    'publicKeyPem': pair.publicKeyPem,
    'jwk': pair.jwk,
    'privateJwk': pair.privateJwk,
    'thumbprint': pair.thumbprint,
  });
}

/// Signs one proof and reports what a server would read out of it.
///
/// Returns `{"error": …}` for anything the package refuses — an unreadable
/// PEM, a relative URL — so the page can show the message rather than a
/// stack trace in the console.
String _createProof(
  String privateKeyPem,
  String url,
  String method,
  String accessToken,
) {
  try {
    final DPoPClient client = DPoPClient(
      _keyPairFor(privateKeyPem),
      nonces: nonces,
    );
    final Stopwatch elapsed = Stopwatch()..start();
    final DPoPProof proof = client.createProof(
      url: Uri.parse(url),
      method: method,
      accessToken: accessToken.isEmpty ? null : accessToken,
    );
    elapsed.stop();
    return jsonEncode(<String, Object?>{
      'token': proof.token,
      'header': _segment(proof.token, 0),
      'payload': _segment(proof.token, 1),
      'headers': proof.headers(),
      'thumbprint': proof.thumbprint,
      'isTokenBound': proof.isTokenBound,
      'microseconds': elapsed.elapsedMicroseconds,
    });
  } on ArgumentError catch (error) {
    return jsonEncode(<String, String>{'error': error.message.toString()});
  } on FormatException catch (error) {
    return jsonEncode(<String, String>{'error': error.message});
  } on StateError catch (error) {
    return jsonEncode(<String, String>{'error': error.message});
  }
}

/// Plays the server's part: issues a nonce for [url]'s origin, the way a
/// `401` with `error="use_dpop_nonce"` would.
String _issueNonce(String url, String nonce) {
  final bool isNew = nonces.update(Uri.parse(url), <String, String>{
    'DPoP-Nonce': nonce,
  });
  return jsonEncode(<String, Object?>{
    'isNew': isNew,
    'nonce': nonces.nonceFor(Uri.parse(url)),
  });
}

/// A JWT segment, decoded the way a server reads it before verifying.
Object? _segment(String token, int index) => jsonDecode(
      utf8.decode(
          base64Url.decode(base64Url.normalize(token.split('.')[index]))),
    );
