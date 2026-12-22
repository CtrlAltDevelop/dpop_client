/// Remembers proof `jti`s only for as long as a proof could still be replayed,
/// where the `seenJtis` set of `validateDPoPProof` grows for ever.
abstract interface class DPoPReplayStore {
  /// Records [jti] until [expiresAt], returning `false` if it is already held.
  ///
  /// [now] is the time the validator judged the proof against. The check and
  /// the insert must be one step, or two copies of a proof can both pass.
  bool add(String jti, {required DateTime expiresAt, required DateTime now});
}

/// A [DPoPReplayStore] for a single process. Several servers behind one
/// address need a shared store instead.
class InMemoryDPoPReplayStore implements DPoPReplayStore {
  /// Creates an empty store.
  InMemoryDPoPReplayStore();

  static const int _minPurgeAt = 1024;

  final Map<String, DateTime> _expiry = <String, DateTime>{};

  int _purgeAt = _minPurgeAt;

  /// How many `jti`s are held, expired ones not yet purged included.
  int get length => _expiry.length;

  @override
  bool add(String jti, {required DateTime expiresAt, required DateTime now}) {
    final DateTime? held = _expiry[jti];
    if (held != null && !now.isAfter(held)) {
      return false;
    }
    _expiry[jti] = expiresAt;
    // Purging only when the store has doubled keeps `add` constant on average.
    if (_expiry.length >= _purgeAt) {
      _expiry.removeWhere((String _, DateTime at) => now.isAfter(at));
      _purgeAt = _expiry.length * 2 < _minPurgeAt
          ? _minPurgeAt
          : _expiry.length * 2;
    }
    return true;
  }
}
