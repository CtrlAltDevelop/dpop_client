/// Remembers the most recent `DPoP-Nonce` each server issued.
///
/// A server that wants a nonce answers `401` with `error="use_dpop_nonce"` and
/// a `DPoP-Nonce` response header. The client retries with that value and
/// keeps using it until the server issues another — and it issues another
/// whenever it likes, on any response, including a successful one
/// (RFC 9449 §8). Doing that by hand means remembering a nonce per server,
/// reading the header off every response, and retrying exactly once.
///
/// Hold one store for the lifetime of a session and hand it to the client:
///
/// ```dart
/// final nonces = DPoPNonceStore();
/// final client = DPoPClient(keyPair, nonces: nonces);
///
/// Future<Response> send(Request request) async {
///   final proof = client.createProof(url: request.url, method: 'POST');
///   final response = await _send(request, proof);
///
///   // Retry once, and only against a nonce we had not already tried.
///   if (nonces.update(request.url, response.headers) &&
///       response.statusCode == 401) {
///     return send(request);
///   }
///   return response;
/// }
/// ```
///
/// Nonces are kept per **origin** — scheme, host and port — because that is
/// the granularity RFC 9449 §8.2 gives them: an authorization server and a
/// resource server run separate nonce spaces, and offering one server's nonce
/// to another earns a fresh `401` at best.
///
/// This is memory only. A nonce is short-lived and server-issued, so losing
/// the lot on restart costs one extra round trip; there is nothing here worth
/// persisting.
class DPoPNonceStore {
  /// Creates an empty store.
  DPoPNonceStore();

  /// The response header a server issues a nonce in, RFC 9449 §8.
  static const String headerName = 'DPoP-Nonce';

  static const String _lowerHeaderName = 'dpop-nonce';

  final Map<String, String> _byOrigin = <String, String>{};

  /// The most recent nonce [url]'s server issued, or `null` if it has not
  /// issued one.
  ///
  /// A client built with this store passes it to every proof on its own;
  /// reach for this only to inspect what is held.
  String? nonceFor(Uri url) => _byOrigin[_originOf(url)];

  /// Takes the nonce out of [responseHeaders] and remembers it for [url]'s
  /// origin.
  ///
  /// Returns `true` when the header carried a nonce this store had not seen
  /// yet — which is exactly the condition for retrying a request that failed
  /// with `use_dpop_nonce`, and the guard against retrying forever against a
  /// server that keeps answering `401` with the same nonce. Returns `false`
  /// when there was no header, or when it repeated the nonce already held.
  ///
  /// Header names are matched case-insensitively: `dart:io` and
  /// `package:http` both lower-case them, but a map assembled by hand or by a
  /// gateway SDK may not.
  bool update(Uri url, Map<String, String> responseHeaders) {
    final String? issued = _nonceIn(responseHeaders);
    if (issued == null || issued.isEmpty) {
      return false;
    }
    final String origin = _originOf(url);
    if (_byOrigin[origin] == issued) {
      return false;
    }
    _byOrigin[origin] = issued;
    return true;
  }

  /// Forgets [url]'s origin's nonce, if it has one.
  ///
  /// Worth doing when a server rejects a proof for a reason other than
  /// `use_dpop_nonce`, so the next request is not built on a nonce the server
  /// has stopped accepting.
  void forget(Uri url) => _byOrigin.remove(_originOf(url));

  /// Forgets every nonce. Call it on sign-out, alongside dropping the key.
  void clear() => _byOrigin.clear();

  static String? _nonceIn(Map<String, String> headers) {
    final String? direct = headers[_lowerHeaderName] ?? headers[headerName];
    if (direct != null) {
      return direct;
    }
    for (final MapEntry<String, String> header in headers.entries) {
      if (header.key.toLowerCase() == _lowerHeaderName) {
        return header.value;
      }
    }
    return null;
  }

  /// `scheme://host:port`, the key a nonce is held under.
  ///
  /// The port is always written out, so a URL that states the default port
  /// and one that leaves it implicit share an entry.
  static String _originOf(Uri url) =>
      '${url.scheme}://${url.host}:${url.hasPort ? url.port : _defaultPortOf(url.scheme)}';

  static int _defaultPortOf(String scheme) => switch (scheme) {
    'https' || 'wss' => 443,
    'http' || 'ws' => 80,
    _ => 0,
  };
}
