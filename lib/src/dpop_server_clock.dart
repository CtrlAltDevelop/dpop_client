import 'encoding.dart';

/// Learns how far each server's clock is from this device's, from the `Date`
/// response header, so `iat` is accepted even when the device clock is wrong.
///
/// Give one to `DPoPClient` or `DPoPSignerClient` and feed it responses:
///
/// ```dart
/// final serverClock = DPoPServerClock();
/// final client = DPoPClient(keyPair, serverClock: serverClock);
///
/// serverClock.update(url, response.headers);
/// ```
///
/// Offsets are kept per origin, so one server's clock never dates a proof
/// meant for another.
class DPoPServerClock {
  /// Creates a clock with no offsets. [clock] is the device clock, for tests.
  DPoPServerClock({DateTime Function()? clock})
      : _clock = clock ?? DateTime.now;

  final DateTime Function() _clock;

  final Map<String, Duration> _offsets = <String, Duration>{};

  /// Records the offset [responseHeaders] shows for [url]'s origin.
  ///
  /// Returns `false`, leaving any earlier offset, when there is no `Date`
  /// header or it is not the RFC 9110 `IMF-fixdate` form servers send.
  bool update(Uri url, Map<String, String> responseHeaders) {
    for (final MapEntry<String, String> header in responseHeaders.entries) {
      if (header.key.toLowerCase() == 'date') {
        final DateTime? date = _parseHttpDate(header.value);
        if (date == null) {
          return false;
        }
        _offsets[originOf(url)] = date.difference(_clock());
        return true;
      }
    }
    return false;
  }

  /// How far [url]'s server is ahead of this device, zero until [update] has
  /// seen it.
  Duration offsetFor(Uri url) => _offsets[originOf(url)] ?? Duration.zero;

  /// The current time as [url]'s server tells it, in UTC.
  DateTime now(Uri url) => _clock().toUtc().add(offsetFor(url));

  static const List<String> _months = <String>[
    'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', //
    'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
  ];

  static final RegExp _httpDate = RegExp(
    r'^\w{3}, (\d{2}) (\w{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$',
  );

  static DateTime? _parseHttpDate(String value) {
    final RegExpMatch? m = _httpDate.firstMatch(value.trim());
    final int month = m == null ? 0 : _months.indexOf(m[2]!) + 1;
    if (m == null || month == 0) {
      return null;
    }
    final int day = int.parse(m[1]!);
    final int hour = int.parse(m[4]!);
    final int minute = int.parse(m[5]!);
    final int second = int.parse(m[6]!);
    final DateTime date = DateTime.utc(
      int.parse(m[3]!),
      month,
      day,
      hour,
      minute,
      second,
    );
    // DateTime.utc rolls an impossible date over rather than refusing it.
    final bool exact =
        date.day == day && hour < 24 && minute < 60 && second < 60;
    return exact ? date : null;
  }
}
