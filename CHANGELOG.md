## 2.7.0 - 2026-12-30

### Added

- `validateDPoPRequest` checks a whole incoming request (headers, `DPoP`
  scheme, proof, key binding) and returns the challenge to answer with.
- `DPoPChallenge.build` and `toHeaderValue` write `WWW-Authenticate`.
- `validateDPoPProofAsync` and `DPoPAsyncReplayStore` for a replay store shared
  by several processes.
- `allowedAlgorithms:` on `validateDPoPProof`.
- `previousSecrets:` on `DPoPNonceIssuer`, to rotate its secret.
- `sendRequest` on both clients: sign, send, retry once for a nonce.
- `createProofWithClaims` on both clients.
- `DPoPProof.header` and `DPoPProof.claims`.
- `DPoPTokenResponse`, which catches a `Bearer` downgrade.
- `dpopWarmUp`, `CallbackDPoPKeyStorage`, `DPoPIssuerKeys.clearAll` and
  `DPoPIssuerKeys.issuers`.

### Fixed

- `validateDPoPProof` rejects a header with `crit` (RFC 7515 4.1.11) as
  `malformed`.
- A stored key record with contradicting coordinates or an impossible
  `createdAt` now throws the documented `FormatException`.
- `validateDPoPProof` accepts a fractional `iat`, which RFC 7519 allows.
- `DPoPSignerRotator` reports why a new key failed even if deleting it fails
  too.

### Performance

- ES384 and ES512 verification is about three times faster on the Dart VM.

## 2.6.1

No change to the package's API or behaviour.

- Search engines: canonical URL and clearer description on the published web page.
- CI: updated the GitHub Actions versions used by the workflows.

## 2.6.0

### Added

- `DPoPChallenge.parse` and `DPoPErrorCode` for `WWW-Authenticate` challenges.
- `DPoPServerClock`, and `serverClock:` on `DPoPClient` and `DPoPSignerClient`,
  to date proofs by the server's `Date` header.
- `dpopAuthorizationUrl` for the `dpop_jkt` authorization request parameter.
- `DPoPAlgorithm.fromServerMetadata`.
- `DPoPReplayStore`, `InMemoryDPoPReplayStore` and
  `validateDPoPProof(replayStore:)`.
- `DPoPNonceIssuer` and `validateDPoPProof(nonceIssuer:)`.
- `DPoPKeyPair.privateKeyPkcs8Pem`.
- `DPoPIssuerKeys`, a rotating key per issuer.
- `DPoPSignerRotator` and `DPoPSignerProvider` for non-extractable keys.

### Changed

- Lowered the SDK floor to Dart 3.4. Runtime floors are now `crypto` 3.0.4, `dart_jsonwebtoken` 3.2.0 and `uuid` 4.5.0.
- ES384 and ES512 signing is faster; signatures are unchanged.
- `validateDPoPProof` compares `htm` with the upper-cased `method`, as
  `createProof` writes it. A lower-case `htm` for a lower-case `method` is now
  a `methodMismatch`.
- `DPoPKeyPair.fromPrivateJwk` now checks `x` or `y` when only one is present,
  so a JWK with a wrong lone coordinate is rejected.
- `DPoPNonceStore.sendWithRetry` retries when the response's nonce differs
  from the one held when the request was sent.

### Fixed

- Concurrent requests answered with the same new nonce now all retry.
- Calling a `DPoPKeyRotator` from its own `onRotated` no longer deadlocks.
- An out-of-range `iat` no longer makes `validateDPoPProof` throw.

## 2.5.1

### Fixed

- Shorten the pubspec `description` to the 60-180 characters pub.dev asks for,
  so the package gets the full file-conventions score.

## 2.5.0

### Added

- **ES384.** `DPoPKeyPair.generate(algorithm: DPoPAlgorithm.es384)` makes a
  P-384 key, and PEM, JWK, thumbprints and proofs follow the key's curve:
  header `alg: ES384`, a 96 byte `r || s` signature. `DPoPSignerClient` infers
  the algorithm from a signer's `crv`, so a keystore-held P-384 key needs no
  new interface. `DPoPKeyPair.algorithm` reports it. ES256 stays the default,
  and other curves are still refused. Signatures are deterministic (RFC 6979)
  and tested against the RFC's published P-256 and P-384 vectors and verified
  with OpenSSL.
- **ES512.** `DPoPKeyPair.generate(algorithm: DPoPAlgorithm.es512)` makes a
  P-521 key with header `alg: ES512` and a 132 byte `r || s` signature; PEM,
  JWK, thumbprints, `DPoPSignerClient` and `validateDPoPProof` follow the
  curve as they do for ES384.
- **`DPoPKeyStorage`** — three methods, `read`, `write`, `delete`, over one
  opaque string — is the seam for a platform keystore, with
  `InMemoryDPoPKeyStorage` for tests.
- **`DPoPKeyRotator`** keeps a key in a `DPoPKeyStorage` and replaces it once
  it is older than `maxAge` (default 30 days), on `rotate()`, or never if you
  call neither. It serialises calls, writes the new key before the optional
  `onRotated` callback runs, exposes `previousThumbprint` to spot tokens bound
  to the old key, and throws on an unreadable record rather than silently
  replacing the key.
- **Nonce expiry and bounds.** `DPoPNonceStore(ttl:, maxEntries:)` stops
  offering a nonce older than `ttl` and drops the least recently used origin
  beyond `maxEntries` (default 256). Both are optional; the default store
  behaves as before.
- **`DPoPNonceStore.sendWithRetry`** is the send, read-nonce, retry-once loop
  written once. It retries on `401` or `400` only, and only for a nonce the
  store had not tried.
- **`validateDPoPProof`** checks a proof as a server does (RFC 9449 §4.3) and
  returns every failure as a `DPoPProofProblem`: `typ`, `alg`, the public JWK
  and that it lies on the curve, the signature, `htm`, `htu`, `iat`, `jti`
  replay, `ath` and `nonce`. A verification aid for tests, not a hardened
  server.
- **`validateDPoPProof` key binding.** `expectedJkt` requires the proof's key
  to have that thumbprint; `requireTokenBinding` requires the access token's
  `cnf.jkt` to name the proof's key and fails closed for an opaque, unbound or
  missing token. Both report the new `DPoPProofProblem.keyMismatch`. Existing
  calls are unaffected.

### Changed

- ES256 verification and variable-base point multiplication are faster:
  a Jacobian ladder with mixed additions, about four times quicker than
  pointycastle's affine one (~1.0 ms against ~4.1 ms per verify). Signing is
  unchanged.
- A P-384 key or JWK is now accepted where 2.4 threw; code that relied on
  that rejection should check `keyPair.algorithm` instead.

## 2.4.1

- Licensed under BSD-3-Clause. Requires a newer Dart SDK; dependencies upgraded. No change to the public API.

## 2.4.0

### Added

- **`DPoPNonceStore`** remembers the most recent `DPoP-Nonce` each server
  issued, keyed by origin, and `DPoPClient(keyPair, nonces: store)` — or
  `DPoPSignerClient(signer, nonces: store)` — puts it in every proof without
  the call site passing it. `store.update(url, response.headers)` reads the
  header off any response, case-insensitively, and returns `true` only when
  the nonce is one this store had not already tried, which is exactly the
  condition for retrying a `use_dpop_nonce` rejection and the guard against
  retrying forever. An explicit `nonce:` still wins. `forget(url)` drops one
  origin, `clear()` the lot.
- **`DPoPKeyPair.fromPrivateJwk` and `privateJwk`** store and restore a key as
  a JWK (RFC 7518 §6.2.2) rather than a PEM — the shape
  `crypto.subtle.exportKey('jwk', …)` gives, a JOSE library in another
  language hands you, and storage that holds JSON wants. `privateJwk` is the
  public `jwk` plus `d`, so the two forms are the same key; `fromPrivateJwk`
  reads only `kty`, `crv`, `d`, `x` and `y`, so a WebCrypto export can be
  passed through with its `ext` and `key_ops` still on it.

  `x` and `y` are optional, since the public half is derived from `d`, and
  **checked** when present: a JWK whose coordinates do not belong to its `d`
  is refused rather than used to publish a key that cannot verify its own
  signatures. A JWK that is not a readable P-256 private key — no `d`,
  another curve, a scalar out of range — throws a `FormatException`, as the
  PEM constructors do.
- **A live demo**, built from the package with `dart compile js` and published
  to [ctrlaltdevelop.github.io/dpop_client](https://ctrlaltdevelop.github.io/dpop_client/):
  generate a key — or paste your own, as a PEM or a JWK — sign a proof for a
  request you describe, and read the claims a server would check. The source
  is in `example/web`, and no key or token leaves the browser.

### Changed

- **Proofs are signed about eleven times faster: ~0.23 ms on the Dart VM,
  down from ~2.8 ms.** Two changes, neither of which alters a signature:

  `pointycastle` holds curve points in affine coordinates, so every addition
  and doubling divides — one modular inverse each, the most expensive
  operation in the field, some 340 of them for a single `k * G`. The
  generator now multiplies in Jacobian coordinates, deferring the division to
  a single inverse at the end. And because the generator never changes, its
  multiples are precomputed into a Lim–Lee comb of eight blocks, so `k * G`
  costs 32 doublings and 32 additions rather than 256 of one and 64 of the
  other. `DPoPKeyPair.generate` and `fromPrivateKeyPem` multiply too, and got
  the same.

  The 255-entry table is built on the first signature — about 15 ms, once,
  and roughly 35 KB held for the life of the process, so a process that signs
  a single proof and exits is slower than it was. The entries are converted
  to affine form a layer at a time with Montgomery's trick, nine modular
  inverses rather than 255, which is what keeps that build from costing more
  than the first forty signatures.

  `ECDSASigner` still derives `k` (RFC 6979) and computes `r` and `s`: the
  only borrowed work is the multiplication, and the tests check it against
  pointycastle's own result for 250 random scalars, for every single-bit
  scalar in all 256 positions, at the comb's row boundaries and on the curve
  equation itself. Signatures are byte-for-byte what they were.
- The P-256 domain parameters are built once per process instead of per call.
  `ECCurve_prime256v1()` decompresses the generator each time it is
  constructed, which `isP256` alone was paying for twice per key.

### Notes

- Nothing in this release changes a proof's bytes, and nothing is removed.
  `DPoPClient(keyPair)` with no store behaves exactly as before.
- A scalar wider than 256 bits is reduced modulo the group order rather than
  refused. `G` has order `n`, so it is the same point pointycastle returns.
- Like `pointycastle` — and like Dart's `BigInt` underneath it — the faster
  multiplication is not constant-time. That is the exposure the package
  already had, and it is why a key that must resist a local side-channel
  attacker belongs in a keystore behind a `DPoPSigner`.

## 2.3.0

### Added

- **`DPoPSigner` and `DPoPSignerClient`** sign proofs with a key the app cannot
  read: a WebCrypto `CryptoKey` (`extractable: false`) or a platform keystore.
  Implement `DPoPSigner` (`publicJwk`, and an async `sign` returning the raw
  64 byte `r || s`) and pass it to `DPoPSignerClient`, whose
  `createProof` is `Future`-returning but otherwise identical to
  `DPoPClient.createProof`. Both clients build claims with the same code. A
  signature of the wrong length, such as a DER one, throws a `StateError`
  instead of yielding a proof no server can verify, and a JWK carrying the
  private member `d` is refused before anything is signed.
- **`DPoPKeyPair` implements `DPoPSigner`**, so `DPoPSignerClient(keyPair)`
  works and one code path can serve both kinds of key.
- **`dpopThumbprint(publicJwk)`** returns the RFC 7638 `jkt` of a bare public
  JWK, for a key with no `DPoPKeyPair` — before any proof exists, at sign-in,
  say. `DPoPKeyPair.thumbprint` now uses it.

### Fixed

- **`createProof` drops the default port of `ws` and `wss` URLs.**
  `wss://host:443/ws` is now `htu: wss://host/ws`, and `ws://host:80/` loses
  its port, as `http` and `https` already did. Dart's `Uri` only normalises
  the latter two, so a WebSocket handshake proof with an explicit default port
  would not have matched the server's copy of the URI.

### Notes

- Any absolute URL with a host is accepted, `ws` and `wss` included.
- An empty `nonce` is treated as no nonce, like `null`: the claim is omitted.
- Proofs are now assembled by this package instead of `dart_jsonwebtoken`,
  which still produces the ES256 signature. Output is unchanged.

## 2.2.0

### Added

- **`DPoPKeyPair.isBoundTo(accessToken)`** compares a JWT access token's
  `cnf.jkt` claim with the key's thumbprint: `true` for a match, `false` for a
  different key — the usual sign of a key regenerated while an old token was
  kept — and `null` when the token carries no readable `cnf.jkt`, as an opaque
  token does. The token is not verified; this is a local staleness check.

### Fixed

- **`fromPrivateKeyPem` reads the output of `openssl ecparam -genkey`.** That
  command writes an `EC PARAMETERS` block ahead of the `EC PRIVATE KEY`, and
  the two bodies were joined and rejected as invalid base64. The key block is
  now picked out of a bundle, so the file works as it is.

### Changed

- Publishing to pub.dev is automated: pushing a `v<version>` tag on `main`
  verifies the tag against `pubspec.yaml` and `CHANGELOG.md`, then publishes
  through GitHub Actions OIDC, with no stored secret.

## 2.1.0

### Fixed

- **`createProof` rejects a URL that is not absolute.** `Uri.parse('/orders')`
  or a URL missing its scheme, such as `api.example.com/orders`, used to be
  signed with an `htu` of `///orders` — a claim no server can match, reported
  only as a flat `invalid_dpop_proof`. It now throws an `ArgumentError` that
  names the argument and shows the expected shape.
- **The `DPoPKeyPair` constructor rejects a key on any curve but P-256.** It
  documented the requirement without checking it, so a P-384 pair was published
  under `crv: P-256` and failed at the server as a bad signature. The named
  constructors already refused other curves; this closes the same gap for keys
  passed in directly.
- The library-level example called `proof.headers` as a getter; it is a method,
  so the snippet on the package page did not do what it appeared to.

### Changed

- CI moved to the shared reusable workflow in CtrlAltDevelop/ci-workflows:
  formatting, `analyze --fatal-infos`, the tests, the example, a changelog
  entry per version, and a pana score with no points lost — the same gate
  across every package here.
- **The SDK floor moves to Dart 3.12.0**, from Dart 3.11.0. This is the floor
  every package here is gated on rather than something the code needs.
- Dependency bounds are explicit ranges rather than carets — a floor that
  resolves on the supported SDK, the next major as the ceiling — so a consumer
  already on an older version in the same major is not forced to move.
- The README carries the pub, pub points, CI and licence badges the other
  packages here carry.

## 2.0.0

Bug fixes to `htu`, a much cheaper signing path, and a dependency tree cut down
to what a proof signer actually needs.

### Fixed

- **`htu` no longer carries the userinfo component.** A target URI (RFC 9110
  §7.1) has none, so a URL of the form `https://user:pass@host/path` produced a
  claim the server could never match — and wrote the password into a JWT
  payload the server is free to log.
- **`htu` normalises an empty path to `/`.** RFC 9110 §7.1 has the client send
  `/` when the path is empty, so a proof for `https://api.example.com` was
  compared against the server's `https://api.example.com/` and rejected.
- **The SEC 1 private key PEM pads the scalar to the full 32 octets.** RFC 5915
  §3 fixes the `privateKey` OCTET STRING at the curve's octet length; the
  previous encoder emitted a minimal-length field, so roughly one generated key
  in 256 was written to storage in a form strict parsers reject. Existing PEMs
  still read back correctly.

### Added

- **`DPoPProof.headers()` returns the `Authorization` header too**, under the
  `DPoP` scheme rather than `Bearer`, as RFC 9449 §7.1 requires for a bound
  token. The token is taken from the proof itself, so the header cannot
  disagree with the `ath` claim. `DPoPProof.isTokenBound` reports whether a
  proof carries one.
- `DPoPKeyPair.fromPrivateKeyPem` accepts PKCS#8 `PRIVATE KEY` PEMs alongside
  the SEC 1 `EC PRIVATE KEY` form, which is what most non-Dart tooling emits.
- A key on any curve but P-256 is now refused with a clear message instead of
  being reinterpreted against P-256's parameters and failing later as an
  unexplained bad signature.
- `DPoPKeyPair.fromPem` rejects a private and public half that do not belong
  together, rather than producing proofs whose embedded JWK cannot verify them.
- `DPoPProof` implements `==` and `hashCode` over its token.
- A GitHub Actions workflow covering the SDK floor and `stable`, a run against
  the oldest permitted dependency versions, and a publish dry run.

### Changed

- **Signing a proof is roughly twice as fast.** The private key was re-encoded
  to PEM and re-parsed on every single request, which cost more than the ECDSA
  signature itself; the signer now takes the parsed key directly, and the PEMs,
  the JWK and the thumbprint are each computed once per key pair.
- **`basic_utils` is no longer a dependency**, replaced by `pointycastle` and
  `asn1lib` directly. This drops `archive`, `ffi`, `http`, `http_parser`,
  `json_annotation`, `logging` and `posix` from the tree — a proof signer has
  no use for an HTTP client or an archive reader. `privateKey` and `publicKey`
  remain the same `pointycastle` types.
- `keyPair.jwk` is unmodifiable, now that one map is shared by every proof.
- Unreadable key material throws `FormatException` consistently.
- Dependency lower bounds are widened to the oldest versions the package is
  tested against, so it resolves alongside more of the ecosystem. The SDK floor
  stays at 3.13.0.

## 1.0.0

Initial release, extracted from an internal application module and corrected
against RFC 9449 on the way out.

- `DPoPKeyPair` — ES256 (P-256) key handling: `generate`, PEM round-tripping
  via `privateKeyPem`, and `fromPrivateKeyPem`, which derives the public half
  from the private scalar so only one PEM has to be stored.
- `DPoPKeyPair.jwk` / `jwkJson` — the public key as a JWK, the form that
  travels in a proof's JWT header.
- `DPoPKeyPair.thumbprint` — the RFC 7638 SHA-256 JWK thumbprint, for checking
  an access token's `cnf.jkt` against the key actually held.
- `DPoPClient.createProof` — a signed `dpop+jwt` per request, carrying `htm`,
  `htu`, `iat` and `jti`, plus `ath` when an access token is supplied and
  `nonce` when a server has demanded one.
- `DPoPProof` — the token with its `headers()` map, defaulting to the
  standard `DPoP` header name and accepting a gateway-specific one.
- **`htu` now excludes the query string and fragment**, as RFC 9449 §4.2
  requires. The internal original signed the full request URI, which a strict
  server rejects — and did so invisibly, since the offending query parameter
  was usually added by an interceptor after the call site.
- **`iat` is truncated to whole seconds rather than rounded**, so it cannot
  land up to half a second in the future and be refused by a server with no
  clock-skew allowance. This required `noIssueAt: true` on the underlying
  signer, which otherwise overwrites `iat` with its own clock — meaning the
  original's computed value never reached the token at all.
- Dartdoc across the public API, a runnable `example/`, and 36 tests covering
  the claim set, the header, signature verification, `htu` normalisation and
  `ath` hashing.
