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
/// [sendWithRetry] wraps that whole loop — send, read the nonce, retry once —
/// so it does not have to be written at every call site.
///
/// Servers rotate nonces, so a store can be told how long to trust one:
/// `DPoPNonceStore(ttl: Duration(minutes: 5))` stops offering a nonce that
/// old, which saves a request the server was going to reject. Memory is
/// bounded too: at most [maxEntries] origins are kept, the least recently
/// used one dropped first.
///
/// This is memory only. A nonce is short-lived and server-issued, so losing
/// the lot on restart costs one extra round trip; there is nothing here worth
/// persisting.
class DPoPNonceStore {
  /// Creates an empty store.
  ///
  /// With a [ttl], a nonce not seen for that long is forgotten; without one
  /// nothing expires, which is the behaviour of earlier versions. At most
  /// [maxEntries] origins are held. [clock] is for tests.
  DPoPNonceStore({this.ttl, this.maxEntries = 256, DateTime Function()? clock})
    : _clock = clock ?? DateTime.now {
    if (maxEntries < 1) {
      throw ArgumentError.value(maxEntries, 'maxEntries', 'must be at least 1');
    }
  }

  /// How long a nonce is trusted after it was last seen, or `null` for ever.
  final Duration? ttl;

  /// The most origins held at once.
  final int maxEntries;

  final DateTime Function() _clock;

  /// The response header a server issues a nonce in, RFC 9449 §8.
  static const String headerName = 'DPoP-Nonce';

  static const String _lowerHeaderName = 'dpop-nonce';

  /// Insertion-ordered, so the first entry is the least recently used.
  final Map<String, _Entry> _byOrigin = <String, _Entry>{};

  /// The most recent nonce [url]'s server issued, or `null` if it has not
  /// issued one.
  ///
  /// A client built with this store passes it to every proof on its own;
  /// reach for this only to inspect what is held.
  String? nonceFor(Uri url) {
    final String origin = _originOf(url);
    final _Entry? entry = _byOrigin[origin];
    if (entry == null) {
      return null;
    }
    if (_isExpired(entry)) {
      _byOrigin.remove(origin);
      return null;
    }
    // Reading counts as use: move it to the most recent end.
    _byOrigin
      ..remove(origin)
      ..[origin] = entry;
    return entry.nonce;
  }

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
    final _Entry? held = _byOrigin[origin];
    final bool isNew = held == null || _isExpired(held) || held.nonce != issued;
    // Even a repeat is stored again: the server vouching for the nonce once
    // more is exactly what the ttl measures.
    _byOrigin
      ..remove(origin)
      ..[origin] = _Entry(issued, _clock());
    while (_byOrigin.length > maxEntries) {
      _byOrigin.remove(_byOrigin.keys.first);
    }
    return isNew;
  }

  /// Sends a request, and sends it once more if the server answers with a
  /// nonce this store had not tried.
  ///
  /// [send] builds the proof and makes the request — it must create a fresh
  /// proof each time it is called, so the retry carries the new nonce the
  /// client reads from this store. After the first response the store is
  /// updated from [headersOf]; the request is repeated only when that response
  /// issued a nonce other than the one held when the request was sent **and** [statusOf] is `401` (a resource server's
  /// challenge) or `400` (an authorization server's `use_dpop_nonce`). The
  /// retry happens once: whatever comes back the second time is returned, so a
  /// server that keeps issuing nonces cannot loop the client.
  ///
  /// ```dart
  /// final response = await nonces.sendWithRetry<http.Response>(
  ///   url: url,
  ///   send: () {
  ///     final proof = client.createProof(url: url, method: 'POST');
  ///     return http.post(url, headers: proof.headers());
  ///   },
  ///   statusOf: (r) => r.statusCode,
  ///   headersOf: (r) => r.headers,
  /// );
  /// ```
  Future<T> sendWithRetry<T>({
    required Uri url,
    required Future<T> Function() send,
    required int Function(T response) statusOf,
    required Map<String, String> Function(T response) headersOf,
  }) async {
    // Compared with what this request could have used, not with what the store
    // holds by the time the answer arrives: a concurrent request may have
    // stored the same new nonce first.
    final String? sent = nonceFor(url);
    final T first = await send();
    final Map<String, String> headers = headersOf(first);
    update(url, headers);
    final String? issued = _nonceIn(headers);
    final int status = statusOf(first);
    if (issued == null ||
        issued.isEmpty ||
        issued == sent ||
        (status != 401 && status != 400)) {
      return first;
    }
    final T second = await send();
    update(url, headersOf(second));
    return second;
  }

  bool _isExpired(_Entry entry) {
    final Duration? limit = ttl;
    return limit != null && _clock().difference(entry.storedAt) > limit;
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

/// A nonce and when the server last vouched for it.
class _Entry {
  const _Entry(this.nonce, this.storedAt);

  final String nonce;
  final DateTime storedAt;
}
