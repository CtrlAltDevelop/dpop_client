import 'dart:convert';

import 'package:dpop_client/dpop_client.dart';
import 'package:test/test.dart';

/// A storage that counts calls.
class RecordingStorage implements DPoPKeyStorage {
  String? value;
  int writes = 0;
  int deletes = 0;

  @override
  Future<String?> read() async => value;

  @override
  Future<void> write(String newValue) async {
    writes++;
    value = newValue;
  }

  @override
  Future<void> delete() async {
    deletes++;
    value = null;
  }
}

void main() {
  late RecordingStorage storage;
  late DateTime clock;

  DPoPKeyRotator rotator({
    Duration maxAge = const Duration(days: 30),
    DPoPAlgorithm algorithm = DPoPAlgorithm.es256,
    DPoPRotationCallback? onRotated,
  }) =>
      DPoPKeyRotator(
        storage: storage,
        maxAge: maxAge,
        algorithm: algorithm,
        clock: () => clock,
        onRotated: onRotated,
      );

  setUp(() {
    storage = RecordingStorage();
    clock = DateTime.utc(2026, 1, 1);
  });

  group('InMemoryDPoPKeyStorage', () {
    test('reads back what was written and forgets on delete', () async {
      final InMemoryDPoPKeyStorage memory = InMemoryDPoPKeyStorage();
      expect(await memory.read(), isNull);
      await memory.write('x');
      expect(await memory.read(), 'x');
      await memory.delete();
      expect(await memory.read(), isNull);
    });
  });

  group('current', () {
    test('generates and persists a key on first use', () async {
      final DPoPKeyRotator r = rotator();
      final DPoPKeyPair key = await r.current();
      expect(storage.writes, 1);
      expect(r.createdAt, clock);
      expect(r.previousThumbprint, isNull);
      expect(key.algorithm, DPoPAlgorithm.es256);
    });

    test('returns the same key while it is young', () async {
      final DPoPKeyRotator r = rotator();
      final DPoPKeyPair first = await r.current();
      clock = clock.add(const Duration(days: 29));
      expect((await r.current()).thumbprint, first.thumbprint);
      expect(storage.writes, 1);
    });

    test('a new rotator over the same storage restores the key', () async {
      final DPoPKeyPair first = await rotator().current();
      final DPoPKeyRotator again = rotator();
      expect((await again.current()).thumbprint, first.thumbprint);
      expect(storage.writes, 1);
      expect(again.createdAt, DateTime.utc(2026, 1, 1));
    });

    test('rotates once the key is older than maxAge', () async {
      final DPoPKeyRotator r = rotator();
      final DPoPKeyPair first = await r.current();
      clock = clock.add(const Duration(days: 31));
      final DPoPKeyPair second = await r.current();
      expect(second.thumbprint, isNot(first.thumbprint));
      expect(r.previousThumbprint, first.thumbprint);
      expect(r.createdAt, clock);
      expect(storage.writes, 2);
    });

    test('concurrent first calls generate one key', () async {
      final DPoPKeyRotator r = rotator();
      final List<DPoPKeyPair> keys = await Future.wait(<Future<DPoPKeyPair>>[
        r.current(),
        r.current(),
        r.current(),
      ]);
      expect(keys.map((DPoPKeyPair k) => k.thumbprint).toSet(), hasLength(1));
      expect(storage.writes, 1);
    });

    test(
      'a corrupt record throws instead of silently replacing the key',
      () async {
        storage.value = '{not json';
        await expectLater(rotator().current(), throwsFormatException);
        storage.value = jsonEncode(<String, Object>{'v': 99});
        await expectLater(rotator().current(), throwsFormatException);
        expect(storage.value, isNotNull);
        expect(storage.writes, 0);
      },
    );
  });

  group('rotate', () {
    test('replaces the key, remembers the old thumbprint, persists', () async {
      final DPoPKeyRotator r = rotator();
      final DPoPKeyPair first = await r.current();
      final DPoPKeyPair second = await r.rotate();
      expect(second.thumbprint, isNot(first.thumbprint));
      expect(r.previousThumbprint, first.thumbprint);
      final DPoPKeyRotator restored = rotator();
      expect((await restored.current()).thumbprint, second.thumbprint);
      expect(restored.previousThumbprint, first.thumbprint);
    });

    test('calls onRotated with the old and new key', () async {
      final List<(DPoPKeyPair?, DPoPKeyPair)> calls =
          <(DPoPKeyPair?, DPoPKeyPair)>[];
      final DPoPKeyRotator r = rotator(
        onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) async =>
            calls.add((previous, next)),
      );
      final DPoPKeyPair first = await r.current();
      final DPoPKeyPair second = await r.rotate();
      expect(calls, hasLength(2));
      expect(calls[0].$1, isNull);
      expect(calls[0].$2.thumbprint, first.thumbprint);
      expect(calls[1].$1!.thumbprint, first.thumbprint);
      expect(calls[1].$2.thumbprint, second.thumbprint);
    });

    test('the new key is persisted before onRotated runs', () async {
      String? seenInStorage;
      final DPoPKeyRotator r = rotator(
        onRotated: (DPoPKeyPair? previous, DPoPKeyPair next) async {
          seenInStorage = storage.value;
        },
      );
      await r.current();
      expect(seenInStorage, isNotNull);
    });

    test('honours the configured algorithm', () async {
      final DPoPKeyRotator r = rotator(algorithm: DPoPAlgorithm.es384);
      expect((await r.current()).algorithm, DPoPAlgorithm.es384);
      expect((await r.rotate()).algorithm, DPoPAlgorithm.es384);
    });
  });

  test('clear deletes the stored key and starts over', () async {
    final DPoPKeyRotator r = rotator();
    final DPoPKeyPair first = await r.current();
    await r.clear();
    expect(storage.deletes, 1);
    expect(r.createdAt, isNull);
    expect((await r.current()).thumbprint, isNot(first.thumbprint));
  });
}
