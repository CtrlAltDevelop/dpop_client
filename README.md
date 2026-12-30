# dpop_client

<p align="center">
  <a href="https://ctrlaltdev.me/dpop_client/">
    <img src="https://img.shields.io/badge/%E2%96%B6_LIVE_DEMO-Try_it_in_your_browser-0175C2?style=for-the-badge&logo=dart&logoColor=white&labelColor=0F172A" alt="Live demo: try it in your browser" height="44">
  </a>
</p>

[![pub package](https://img.shields.io/pub/v/dpop_client.svg)](https://pub.dev/packages/dpop_client)
[![pub points](https://img.shields.io/pub/points/dpop_client)](https://pub.dev/packages/dpop_client/score)
[![pub likes](https://img.shields.io/pub/likes/dpop_client)](https://pub.dev/packages/dpop_client/score)
[![CI](https://github.com/CtrlAltDevelop/dpop_client/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/CtrlAltDevelop/dpop_client/actions/workflows/ci.yml?query=branch%3Amain)
[![license: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](https://github.com/CtrlAltDevelop/dpop_client/blob/main/LICENSE)
[![live demo](https://img.shields.io/badge/demo-live-brightgreen)](https://ctrlaltdev.me/dpop_client/)
[![Dart](https://img.shields.io/badge/Dart-%5E3.4-0175C2?logo=dart&logoColor=white)](https://dart.dev)
[![last commit](https://img.shields.io/github/last-commit/CtrlAltDevelop/dpop_client/main)](https://github.com/CtrlAltDevelop/dpop_client/commits/main)

DPoP proof JWTs for Dart, as specified by
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) — ES256, ES384 and ES512 key
handling, PEM and JWK storage, automatic key rotation, JWK thumbprints,
access-token binding, server-supplied nonces and a proof validator for tests.

Pure Dart, so it works in Flutter apps, server code and CLIs alike.

```dart
final keyPair = DPoPKeyPair.generate();
await secureStorage.write('dpop_key', keyPair.privateKeyPem);

final proof = DPoPClient(keyPair).createProof(
  url: Uri.parse('https://api.example.com/v1/orders?limit=20'),
  method: 'POST',
  accessToken: accessToken,
);

// {'DPoP': 'eyJ0eXAiOiJkcG9w…', 'Authorization': 'DPoP <access token>'}
request.headers.addAll(proof.headers());
```

## Why

A bearer token is a password: whoever holds it is the user. DPoP fixes that by
binding the token to a key pair the client generates and never sends. Every
request carries a short-lived JWT — the *proof* — signed by that key and
covering the request's method and URI, so a token lifted from a log or a proxy
is inert without the private key alongside it.

The mechanics are small but unforgiving. Get the `htu` normalisation, the `ath`
hash or the `iat` truncation slightly wrong and the server rejects every
request with a message that names none of them. This package is those details.

## Install

```yaml
dependencies:
  dpop_client: ">=2.7.0 <3.0.0"
```

Requires Dart 3.4.0 or newer, and so any Flutter release shipping that SDK or
later — Flutter 3.22.0 and up. There is no `flutter` constraint in
`pubspec.yaml`, so the package still resolves in server and CLI projects with no
Flutter SDK installed.

## Keys

`DPoPKeyPair` wraps an ES256 (P-256) pair by default — the pairing
authorization servers actually implement — or an ES384 (P-384) or ES512 (P-521) one, below.

```dart
final keyPair = DPoPKeyPair.generate();
```

Persist `privateKeyPem` and nothing else: the public half is derived from the
private scalar on restore.

```dart
final keyPair = DPoPKeyPair.fromPrivateKeyPem(await storage.read('dpop_key'));
```

Both PEM forms are accepted: the SEC 1 `EC PRIVATE KEY` block this package
emits, and the PKCS#8 `PRIVATE KEY` block most other tooling produces. A key on
any curve but P-256 is refused outright rather than reinterpreted.

### Or as a JWK

Storage that holds JSON rather than PEM — and anything that has to interoperate
with WebCrypto or a JOSE library elsewhere — can keep the key as a JWK instead:

```dart
await storage.write('dpop_key', jsonEncode(keyPair.privateJwk));

final keyPair = DPoPKeyPair.fromPrivateJwk(
  jsonDecode(await storage.read('dpop_key')) as Map<String, dynamic>,
);
```

`privateJwk` is the public `jwk` plus `d`, so the two forms are
the same key — `fromPrivateJwk` and `fromPrivateKeyPem` give byte-identical
proofs. It is what `crypto.subtle.exportKey('jwk', …)` produces, and
`fromPrivateJwk` reads a WebCrypto export as it arrives: only `kty`, `crv`,
`d`, `x` and `y` are looked at, so `ext` and `key_ops` can stay on it.

`x` and `y` are optional, since the public half is derived from `d`, and
checked when they are there — a JWK whose coordinates do not belong to its `d`
is refused rather than used to publish a key that cannot verify its own
signatures.

`privateJwk` carries the private key: it belongs in the keystore with
`privateKeyPem`, never in a log or a header. `jwk` is the publishable one, and
`dpopThumbprint` refuses anything carrying `d` for exactly that reason.

The private key is the client's identity for every token bound to it. Keep it
in the platform keystore — `flutter_secure_storage`, the Keychain, the Android
keystore — not in plain preferences, and generate a fresh pair on sign-out so
the old one cannot be used to keep presenting an old token.

### Thumbprints

`thumbprint` is the key's [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)
SHA-256 JWK thumbprint — the `jkt` an authorization server records against a
DPoP-bound access token. Compare it against the token's `cnf.jkt` claim to
confirm a token you have been issued is bound to the key you hold, which is
worth doing after restoring a key from storage:

```dart
if (decodedToken['cnf']?['jkt'] != keyPair.thumbprint) {
  // This token belongs to a key we no longer have. Re-authenticate.
}
```

## Proofs

One proof per request. They are bound to a method, a URI and a moment, so
caching one is never right.

```dart
final client = DPoPClient(keyPair);

final proof = client.createProof(
  url: Uri.parse('https://api.example.com/v1/orders?limit=20'),
  method: 'POST',
  accessToken: accessToken,
);
```

| Claim | Set from | Notes |
| ----- | -------- | ----- |
| `htm` | `method` | Upper-cased. |
| `htu` | `url`    | **Query, fragment and userinfo are dropped**, per RFC 9449 §4.2. An empty path becomes `/`. |
| `iat` | now      | Truncated to whole seconds, never rounded up. |
| `jti` | UUID v4  | Fresh per proof, so a server's replay cache never collides. |
| `ath` | `accessToken` | Unpadded base64url SHA-256 of the token. Omitted when no token is passed. |
| `nonce` | `nonce` | Omitted when null **or empty**. |

The public JWK travels in the JWT header, alongside `typ: dpop+jwt` and
`alg: ES256`.

### Pass the URL as you will send it

`htu` carries no query string. Hand `createProof` the full URL and let it
normalise — do not trim at the call site, and do not assume your HTTP client
gives you a clean one. This is the single most common way a DPoP integration
fails, because a query parameter added by an interceptor (a `?lang=` on every
request, say) is invisible at the point the proof is built.

Rebuilding the URI also applies the normalisations the server will have applied
to its own copy:

- a redundantly-stated default port is dropped, so `https://api.example.com:443/x`
  and `https://api.example.com/x` agree;
- **userinfo is dropped** — a target URI has no userinfo component, so leaving it
  in both guarantees a mismatch and writes any password in the URL into a JWT
  payload the server is free to log;
- **an empty path becomes `/`** — RFC 9110 §7.1 has the client send `/` when the
  path is empty, so `https://api.example.com` is reconstructed server-side as
  `https://api.example.com/`.

### Send the token under the DPoP scheme, not Bearer

A DPoP-bound access token is presented with `Authorization: DPoP <token>`, not
`Authorization: Bearer <token>` (RFC 9449 §7.1). A perfectly good proof sent
alongside a `Bearer` header is still rejected, and this is the step integrations
miss most often — the proof looks right, so the header rarely gets a second look.

`headers()` emits both, so there is nothing to remember:

```dart
final proof = client.createProof(
  url: url,
  method: 'POST',
  accessToken: accessToken,
);

request.headers.addAll(proof.headers());
// {'DPoP': 'eyJ0eXAiOiJkcG9w…', 'Authorization': 'DPoP <access token>'}
```

The token comes from the proof itself rather than a second argument, so the
`Authorization` header can never disagree with the `ath` claim. Create a proof
without an access token — the token request itself — and no `Authorization`
header is produced, matching the absent `ath`.

### Other algorithms: ES384 and ES512

ES256 is the default. Where a server asks for a larger curve, generate a P-384
(or P-521) key and everything else works unchanged — the proof header says
`ES384` (or `ES512`), the signature is the 96 byte (132 byte for ES512)
`r || s`, and PEM, JWK, thumbprints and `DPoPSignerClient` all follow the key's
curve:

```dart
final keyPair = DPoPKeyPair.generate(algorithm: DPoPAlgorithm.es384);
final proof = DPoPClient(keyPair).createProof(url: url, method: 'GET');
```

A `DPoPSigner` whose `publicJwk` is `crv: P-384` signs ES384 the same way, and
`crv: P-521` signs ES512. Each algorithm is deterministic (RFC 6979); the tests
pin them to the RFC's published signatures and verify them with OpenSSL. Other
curves are refused, not reinterpreted.

### Key storage and rotation

`DPoPKeyStorage` is the seam for wherever your platform keeps secrets: three
methods — `read`, `write`, `delete` — over one opaque string. Implement it
over the Keychain, the Android Keystore or `flutter_secure_storage`;
`InMemoryDPoPKeyStorage` is there for tests.

`DPoPKeyRotator` sits on top of one and keeps the key fresh:

```dart
final rotator = DPoPKeyRotator(
  storage: SecureStorageKeys(storage),
  maxAge: const Duration(days: 30),
  onRotated: (previous, next) => refreshTokensFor(next),
);

final client = DPoPClient(await rotator.current());
```

`current()` restores the stored key, generates one on first use, and replaces
it once it is older than `maxAge`. `rotate()` replaces it now — after a
suspected leak, say — and `clear()` forgets it on sign-out. The new key is
written before `onRotated` runs, concurrent callers share one key, and an
unreadable stored record throws instead of being silently replaced, since
that would orphan every token bound to it. A rotation changes the thumbprint,
so tokens bound to the old key stop working: `previousThumbprint` and
`keyPair.isBoundTo(token)` tell you which ones.

### Nonces

A server that wants a nonce answers `401` with `error="use_dpop_nonce"` and a
`DPoP-Nonce` response header. Retry with that value, and keep using the most
recent one the server sent until it issues another — which it may do on any
response, including a successful one (RFC 9449 §8).

`DPoPNonceStore` holds that state. Give one to the client and every proof
carries the right nonce for the server it is going to:

```dart
final nonces = DPoPNonceStore();
final client = DPoPClient(keyPair, nonces: nonces);

await nonces.sendWithRetry<http.Response>(
  url: url,
  send: () {
    final proof = client.createProof(url: url, method: 'POST');
    return http.post(url, headers: proof.headers());
  },
  statusOf: (r) => r.statusCode,
  headersOf: (r) => r.headers,
);
```

`sendWithRetry` sends, reads the nonce off the response, and sends again — at
most once — when the server answered `401` or `400` with a nonce other than the
one the request was sent with, so concurrent requests each get their retry.

Nonces are kept per **origin** — scheme, host and port — because that is the
granularity the RFC gives them: an authorization server and a resource server
run separate nonce spaces, and offering one server's nonce to another earns a
fresh `401` at best. Header names are matched case-insensitively, so a map
from `dart:io`, `package:http` or a gateway SDK all work.

Servers rotate nonces, so `DPoPNonceStore(ttl: Duration(minutes: 5))` stops
offering one that old, and `maxEntries` (default 256) bounds memory by
dropping the least recently used origin. Both are optional; with neither the
store behaves as it always did.

Passing `nonce:` to `createProof` still overrides the store, `forget(url)`
drops one origin — worth doing when a server rejects a proof for some *other*
reason — and `clear()` empties it on sign-out. The store is memory only: a
nonce is short-lived and server-issued, so losing the lot on restart costs one
round trip and nothing else.

### Keys you cannot read

`DPoPKeyPair` holds the private key in Dart memory. If your key lives where
script and Dart code must not read it — a WebCrypto `CryptoKey` created with
`extractable: false`, the Android Keystore, the iOS Keychain — implement
`DPoPSigner` over it and use `DPoPSignerClient`. Signing there is async, so
`createProof` returns a `Future`; everything else, including claims and
`headers()`, is the same.

```dart
class WebCryptoSigner implements DPoPSigner {
  @override
  final Map<String, String> publicJwk; // kty, crv, x, y — public members only

  @override
  Future<Uint8List> sign(Uint8List message) async {
    // Must return the raw 64 byte r || s, which is what WebCrypto's ECDSA
    // already gives. A DER signature is rejected with a StateError.
    return signWithKeystore(message);
  }
}

final client = DPoPSignerClient(WebCryptoSigner(...));
final proof = await client.createProof(url: url, method: 'GET');
```

Limit `publicJwk` to exactly `kty`, `crv`, `x` and `y`. It is published as-is in
every proof's header, and a WebCrypto export also carries `ext` and `key_ops`,
which would travel with every request. They do no harm to the thumbprint, which
ignores them, but a proof has no use for them. Copy the four members out of the
exported JWK rather than passing it through.

`dpopThumbprint(jwk)` gives the key's `jkt` from the public JWK alone, for the
moment before any proof exists (`client.thumbprint` is the same value).
`createProof` accepts `ws` and `wss` URLs too, for a WebSocket handshake, and
drops their default ports (`wss:443`, `ws:80`).

### Checking a token is bound to your key

A JWT access token carries the key it is bound to in `cnf.jkt`. After
restoring a key or refreshing a token, `isBoundTo` tells you whether the two
still agree:

```dart
switch (keyPair.isBoundTo(accessToken)) {
  case true:  // bound to this key
  case false: // bound to another key — sign in again
  case null:  // opaque token; introspect it to find out
}
```

The token is read, not verified — this catches a stale key, it is not a trust
decision.

### Non-standard header names

RFC 9449 specifies the `DPoP` header. If your gateway wants something else,
name it:

```dart
request.headers.addAll(proof.headers(name: 'X-DPOP'));
```

Some gateways also want the JWK in a header of its own, even though the proof
already carries it. `keyPair.jwkJson` is that value.

## More helpers

**Challenges.** `DPoPChallenge.parse` reads the `DPoP` challenge of a
`WWW-Authenticate` header into a typed, throwable value:

```dart
final challenge = DPoPChallenge.parse(response.headers['www-authenticate']);
if (challenge?.error == DPoPErrorCode.invalidToken) await refreshTokens();
```

**Wrong device clock.** Feed responses to a `DPoPServerClock` and `iat` follows
each server's `Date` header:

```dart
final serverClock = DPoPServerClock();
final client = DPoPClient(keyPair, serverClock: serverClock);
serverClock.update(url, response.headers);
```

**Authorization request.** `dpopAuthorizationUrl(url, keyPair.thumbprint)`
adds `dpop_jkt` (RFC 9449 §10).

**Server metadata.** `DPoPAlgorithm.fromServerMetadata(metadata)` picks an
algorithm from `dpop_signing_alg_values_supported`, or returns `null`.

**Replays.** `validateDPoPProof(..., replayStore: InMemoryDPoPReplayStore())`
remembers each `jti` only while its proof could still be accepted. Implement
`DPoPReplayStore` for a store shared inside one process.

**Stateless nonces.** `DPoPNonceIssuer(secret: bytes)` issues HMAC-signed
nonces with `issue()`; check them with `verify`, or pass `nonceIssuer:` to the
validator.

**PKCS#8.** `keyPair.privateKeyPkcs8Pem` is the `PRIVATE KEY` form for Java,
Go and WebCrypto tooling.

**A key per issuer.** `DPoPIssuerKeys(storageFor: ...)` hands out one
`DPoPKeyRotator` per authorization server.

**Rotating keystore keys.** `DPoPSignerRotator` rotates non-extractable keys:
implement `DPoPSignerProvider` (`generate`, `load`, `delete`) over the
keystore, and only the key's id is stored.

**A whole request, client side.** `sendRequest` signs, sends and retries once
when the server asks for a nonce:

```dart
final response = await client.sendRequest<http.Response>(
  url: url,
  method: 'GET',
  accessToken: accessToken,
  send: (headers) => http.get(url, headers: headers),
  statusOf: (r) => r.statusCode,
  headersOf: (r) => r.headers,
);
```

**A whole request, server side.** `validateDPoPRequest` checks the headers, the
proof and that the token names the proof's key. Verify the access token itself
(signature, expiry, scope) separately.

```dart
final result = validateDPoPRequest(
  method: request.method,
  url: request.requestedUri, // absolute, not the relative request.url
  headers: request.headers,
  replayStore: replays,
);
if (!result.isValid) {
  response.statusCode = 401;
  response.headers['WWW-Authenticate'] = result.challenge!.toHeaderValue();
}
```

`DPoPChallenge.build` writes a challenge of your own. For several processes,
implement `DPoPAsyncReplayStore` and use `validateDPoPProofAsync`;
`validateDPoPRequest` itself takes only the in-process `DPoPReplayStore`.
`allowedAlgorithms:` narrows what is accepted, and
`DPoPNonceIssuer(secret: fresh, previousSecrets: [old])` rotates the nonce
secret without rejecting nonces in flight.

**Token responses.** A server that ignored your proof answers `Bearer`:

```dart
final tokens = DPoPTokenResponse.fromJson(jsonDecode(response.body));
tokens.ensureBoundTo(keyPair.thumbprint); // throws StateError
```

**Smaller things.** `client.createProofWithClaims(claims: {...})` adds claims of
your own; `proof.header` and `proof.claims` decode a proof for logs and tests;
`CallbackDPoPKeyStorage` wraps a secure store in three functions;
`DPoPIssuerKeys.clearAll()` drops every issuer's key on sign-out; and
`dpopWarmUp()` builds the signing table before the first request needs it.

## Three details this package gets right

Each is easy to get wrong by hand, and none produces a diagnosable error when
you do.

**`iat` is truncated, not rounded.** Rounding pushes the timestamp up to half a
second into the future, which a server with no clock-skew allowance rejects.
A hand-rolled signer built on `dart_jsonwebtoken` also has to pass
`noIssueAt: true`, since the library otherwise overwrites `iat` with its own
clock on the way out — so code that computes `iat` carefully often finds the
value never reaches the token.

**`htu` excludes the query, the fragment and the userinfo, and never has an
empty path.** See above.

**The bound token is sent under the `DPoP` scheme.** See above.

## Speed

A proof costs one ES256 signature, and an ES256 signature costs one scalar
multiplication of the curve's generator. Two things make that cheap here, and
neither changes what a signature is:

- **Jacobian coordinates.** `pointycastle` holds points in affine form, where
  every addition and doubling divides — a modular inverse each, roughly fifty
  times the cost of a multiplication, some 340 of them per signature. The
  ladder here runs on multiplications and divides once, at the end.
- **A fixed-base comb.** The generator never changes, so its multiples are
  precomputed: `k * G` costs 32 doublings and 32 additions rather than 256 and
  64.

**~0.23 ms per proof on the Dart VM, down from ~2.8 ms** — about eleven times
faster. Key generation and `fromPrivateKeyPem` multiply too, and got the same.

The table that makes it work is 255 points, built on the first signature:
about 15 ms once, and roughly 35 KB held for the life of the process. A
process that signs a single proof and exits is therefore slower than it was;
everything that stays signed in is far faster.

`ECDSASigner` still derives `k` (RFC 6979) and computes `r` and `s`; only the
multiplication is this package's, and the tests check it against
pointycastle's own answer for 250 random scalars, for every single-bit scalar
in all 256 positions, at the comb's row boundaries and against the curve
equation. Signatures are byte-for-byte unchanged.

Two things follow from this. Hold one `DPoPClient` and one `DPoPKeyPair` for
the session — every derived value, from the PEMs to the thumbprint, is
computed once and cached on the key pair. And on the web, where `BigInt` runs
an order of magnitude slower than on the VM, prefer a WebCrypto key behind a
`DPoPSigner`: it is both faster and unextractable.

Like `pointycastle` — and like Dart's `BigInt` underneath it — none of this is
constant-time. That is the exposure the package always had, and it is the
other reason a key that must resist a local side-channel attacker belongs in a
platform keystore rather than in Dart memory.

**Verification** (`validateDPoPProof`) runs on the same arithmetic. An ES256
verify is `u1 * G + u2 * Q`: the first product comes from the comb, the second
from a Jacobian double-and-add with mixed additions that divides once at the
end. **~1.0 ms against ~4.1 ms** for pointycastle's `ECDSASigner` on the Dart
VM, and the tests check every verdict against it, including corrupted
signatures and out-of-range scalars. ES384 and ES512 sign with the same
Jacobian ladder, without the comb, and verify with it too.

## Verifying a proof

`validateDPoPProof` checks a proof the way a server does (RFC 9449 §4.3), so a
test can assert that what your client signs is what a server accepts:

```dart
final result = validateDPoPProof(
  proof.token,
  method: 'POST',
  url: Uri.parse('https://api.example.com/v1/orders'),
  accessToken: accessToken,
  nonce: expectedNonce,
  seenJtis: seen, // a Set<String>; adds the jti of every proof that passes
);

expect(result.isValid, isTrue, reason: '${result.problems}');
expect(result.thumbprint, keyPair.thumbprint);
```

It checks `typ`, a supported `alg` (so never `none` or a symmetric one), a
public `jwk` that lies on the curve, the signature, `htm`, `htu`, `iat`
against `maxAge` and `clockSkew`, a `jti` not in `seenJtis`, `ath` and
`nonce`, and reports every failure as a `DPoPProofProblem` rather than
throwing. Pass `expectedJkt` to require the proof's key to have that
thumbprint, or `requireTokenBinding: true` (with `accessToken`) to require the
token's `cnf.jkt` to name the proof's key; either mismatch is
`DPoPProofProblem.keyMismatch`, and the binding check fails closed for an
opaque or unbound token. It is a verification **aid**, not a hardened server: the shared
replay store behind `validateDPoPProofAsync` is yours to provide. If
you write a verifier on `dart_jsonwebtoken`, note that `JWT.verify` rejects a
proof unless you pass `checkHeaderType: false` — a DPoP proof is typed
`dpop+jwt`, not `JWT`.

## Scope

- ES256 (P-256), ES384 (P-384) and ES512 (P-521). RFC 9449 permits other
  algorithms; servers rarely do. A key on any other curve is refused, not
  reinterpreted.
- Signing, plus a validator for tests and prototypes. No HTTP client —
  `DPoPNonceStore` reads a header map you hand it and never sends anything
  itself.
- No storage of its own. `DPoPKeyStorage` is the interface; you supply the
  platform keystore behind it, or keep the key there and sign through a
  `DPoPSigner`.

The dependency footprint is deliberately small — `pointycastle` and `asn1lib`
for the curve and the PEMs, `dart_jsonwebtoken` for the ES256 signature, `crypto` and
`uuid`. Nothing here pulls in an HTTP client or a logger.

## The demo

[ctrlaltdev.me/dpop_client](https://ctrlaltdev.me/dpop_client/)
is this package compiled to JavaScript: generate a key, describe a request,
and read the proof's claims the way a server would. Nothing is mocked and
nothing leaves the browser. Its source is [`example/web`](example/web), and
[`example/dpop_client_example.dart`](example/dpop_client_example.dart) is the
same walk-through on the command line.

## Upgrading from 1.x

`headers()` now also returns the `Authorization` header when the proof carries
an access token. If you were setting that header yourself, drop your own line —
and if you were setting it to `Bearer`, that was the bug this closes.

```dart
// 1.x
request.headers['Authorization'] = 'Bearer $accessToken';
request.headers.addAll(proof.headers());

// 2.0
request.headers.addAll(proof.headers());
```

Three behaviours changed, each of them a fix:

- `htu` no longer carries userinfo, and an empty path is now emitted as `/`.
  Proofs for `https://api.example.com` and for URLs with credentials in them
  change value — in both cases to the one the server was already expecting.
- `DPoPKeyPair.fromPrivateKeyPem` and `fromPem` throw [FormatException] on
  unreadable input, where 1.x surfaced whatever the underlying library threw.
  `fromPem` now also rejects two halves that do not belong together.
- `keyPair.jwk` is an unmodifiable map, since it is shared across every proof
  the key signs rather than rebuilt per call.

`basic_utils` is no longer a dependency. `privateKey` and `publicKey` are the
same `pointycastle` classes they always were, so if you touched them directly,
import `package:pointycastle/ecc/api.dart` instead of
`package:basic_utils/basic_utils.dart`.

## License

BSD-3-Clause — see [LICENSE](LICENSE).
