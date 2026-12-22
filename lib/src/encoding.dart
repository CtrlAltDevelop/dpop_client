import 'dart:convert';

/// Encodes [bytes] as base64url with the `=` padding stripped — the form every
/// JOSE field uses.
///
/// Internal to the package: not exported from `dpop_client.dart`.
String base64UrlUnpadded(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// `scheme://host:port`, the key per-server state is held under.
///
/// The port is always written out, so a URL that states the default port and
/// one that leaves it implicit share an entry.
String originOf(Uri url) =>
    '${url.scheme}://${url.host}:${url.hasPort ? url.port : _defaultPortOf(url.scheme)}';

int _defaultPortOf(String scheme) => switch (scheme) {
      'https' || 'wss' => 443,
      'http' || 'ws' => 80,
      _ => 0,
    };
