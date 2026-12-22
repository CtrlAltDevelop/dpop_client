import 'dart:async';

/// Runs actions one at a time. Actions started from inside a [reentrant]
/// callback queue among themselves instead: waiting behind the action that is
/// awaiting the callback would deadlock both.
///
/// Internal to the package: not exported from `dpop_client.dart`.
class SerialQueue {
  Future<void> _tail = Future<void>.value();

  /// Runs [action] after everything queued before it.
  Future<T> run<T>(Future<T> Function() action) {
    final Object? holder = Zone.current[this];
    if (holder is _Holder && holder.active) {
      return holder.queue.run(action);
    }
    final Future<T> result = _tail.then((_) => action());
    // The queue must survive a failed action, or one bad read would wedge
    // every later call.
    _tail = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  /// Runs [callback], from within a queued action, letting it call [run].
  Future<void> reentrant(Future<void> Function() callback) async {
    final _Holder holder = _Holder();
    try {
      await runZoned(callback, zoneValues: <Object?, Object?>{this: holder});
    } finally {
      // Work the callback left running queues like any other caller, after
      // what it already started here has finished.
      holder.active = false;
      await holder.queue._tail;
    }
  }
}

class _Holder {
  bool active = true;
  final SerialQueue queue = SerialQueue();
}
