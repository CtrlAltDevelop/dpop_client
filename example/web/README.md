# The dpop_client demo

The page behind
[ctrlaltdevelop.github.io/dpop_client](https://ctrlaltdevelop.github.io/dpop_client/):
generate a key, sign a proof for a request you describe, and read the claims
a server would check. It is the package itself compiled with
`dart compile js` — nothing is mocked, and no key or token leaves the browser.

Run it locally from the repository root:

```bash
dart compile js -O2 -o example/web/main.dart.js example/web/main.dart
```

```bash
python3 -m http.server --directory example/web 8000
```

Then open <http://localhost:8000>. Any static file server will do; the page
is three files and talks to nothing.

`main.dart.js` is built, not committed; `.github/workflows/pages.yml` runs the
same command on every merge into `main`.

`main.dart` holds only the calls worth showing — `DPoPKeyPair.generate`,
`DPoPClient.createProof`, `DPoPNonceStore.update` — and hands them to the page
as three JavaScript functions. The DOM work stays in `index.html`, so the demo
needs no web framework.
