import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

class Reply {
  const Reply(this.status, [this.headers = const <String, String>{}]);
  final int status;
  final Map<String, String> headers;
}

void main() {
  final Uri url = Uri.parse('https://api.example.com/orders');
  late DateTime clock;
  DateTime now() => clock;

  setUp(() => clock = DateTime.utc(2026, 1, 1));

  group('expiry', () {
    test('a nonce older than ttl is no longer offered', () {
      final DPoPNonceStore store = DPoPNonceStore(
        ttl: const Duration(minutes: 5),
        clock: now,
      )..update(url, <String, String>{'dpop-nonce': 'a'});
      clock = clock.add(const Duration(minutes: 4));
      expect(store.nonceFor(url), 'a');
      clock = clock.add(const Duration(minutes: 2));
      expect(store.nonceFor(url), isNull);
    });

    test('a repeated nonce refreshes its age but still reports not new', () {
      final DPoPNonceStore store = DPoPNonceStore(
        ttl: const Duration(minutes: 5),
        clock: now,
      )..update(url, <String, String>{'dpop-nonce': 'a'});
      clock = clock.add(const Duration(minutes: 4));
      expect(store.update(url, <String, String>{'dpop-nonce': 'a'}), isFalse);
      clock = clock.add(const Duration(minutes: 4));
      expect(store.nonceFor(url), 'a');
    });

    test('an expired nonce reported again counts as new', () {
      final DPoPNonceStore store = DPoPNonceStore(
        ttl: const Duration(minutes: 1),
        clock: now,
      )..update(url, <String, String>{'dpop-nonce': 'a'});
      clock = clock.add(const Duration(minutes: 2));
      expect(store.update(url, <String, String>{'dpop-nonce': 'a'}), isTrue);
    });

    test('without a ttl nothing expires', () {
      final DPoPNonceStore store = DPoPNonceStore(clock: now)
        ..update(url, <String, String>{'DPoP-Nonce': 'a'});
      clock = clock.add(const Duration(days: 400));
      expect(store.nonceFor(url), 'a');
    });
  });

  group('capacity', () {
    test('evicts the least recently used origin', () {
      final DPoPNonceStore store = DPoPNonceStore(maxEntries: 2);
      final Uri a = Uri.parse('https://a.example/x');
      final Uri b = Uri.parse('https://b.example/x');
      final Uri c = Uri.parse('https://c.example/x');
      store
        ..update(a, <String, String>{'dpop-nonce': '1'})
        ..update(b, <String, String>{'dpop-nonce': '2'});
      expect(store.nonceFor(a), '1'); // touch a, so b is now the oldest
      store.update(c, <String, String>{'dpop-nonce': '3'});
      expect(store.nonceFor(b), isNull);
      expect(store.nonceFor(a), '1');
      expect(store.nonceFor(c), '3');
    });

    test('rejects a non-positive capacity', () {
      expect(() => DPoPNonceStore(maxEntries: 0), throwsArgumentError);
    });
  });

  group('sendWithRetry', () {
    Future<Reply> run(
      DPoPNonceStore store,
      List<Reply> replies,
      List<String?> seen,
    ) {
      int call = 0;
      return store.sendWithRetry<Reply>(
        url: url,
        send: () async {
          seen.add(store.nonceFor(url));
          return replies[call++];
        },
        statusOf: (Reply r) => r.status,
        headersOf: (Reply r) => r.headers,
      );
    }

    test('retries once with the nonce the server issued', () async {
      final List<String?> seen = <String?>[];
      final Reply result = await run(
          DPoPNonceStore(),
          const <Reply>[
            Reply(401, {'DPoP-Nonce': 'n1'}),
            Reply(200),
          ],
          seen);
      expect(result.status, 200);
      expect(seen, <String?>[null, 'n1']);
    });

    test('also retries a 400 challenge, as token endpoints send', () async {
      final List<String?> seen = <String?>[];
      final Reply result = await run(
          DPoPNonceStore(),
          const <Reply>[
            Reply(400, {'dpop-nonce': 'n1'}),
            Reply(200),
          ],
          seen);
      expect(result.status, 200);
      expect(seen, hasLength(2));
    });

    test('never retries more than once', () async {
      final List<String?> seen = <String?>[];
      final Reply result = await run(
          DPoPNonceStore(),
          const <Reply>[
            Reply(401, {'dpop-nonce': 'n1'}),
            Reply(401, {'dpop-nonce': 'n2'}),
            Reply(200),
          ],
          seen);
      expect(result.status, 401);
      expect(seen, hasLength(2));
    });

    test('does not retry when the nonce is one already tried', () async {
      final DPoPNonceStore store = DPoPNonceStore()
        ..update(url, <String, String>{'dpop-nonce': 'n1'});
      final List<String?> seen = <String?>[];
      final Reply result = await run(
          store,
          const <Reply>[
            Reply(401, {'dpop-nonce': 'n1'}),
          ],
          seen);
      expect(result.status, 401);
      expect(seen, hasLength(1));
    });

    test('does not retry a success, but keeps its fresh nonce', () async {
      final DPoPNonceStore store = DPoPNonceStore();
      final List<String?> seen = <String?>[];
      final Reply result = await run(
          store,
          const <Reply>[
            Reply(200, {'dpop-nonce': 'n9'}),
          ],
          seen);
      expect(result.status, 200);
      expect(seen, hasLength(1));
      expect(store.nonceFor(url), 'n9');
    });

    test('does not retry a 401 without a nonce', () async {
      final List<String?> seen = <String?>[];
      await run(DPoPNonceStore(), const <Reply>[Reply(401)], seen);
      expect(seen, hasLength(1));
    });
  });
}
