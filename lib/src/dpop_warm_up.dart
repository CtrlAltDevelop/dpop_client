import 'ec_keys.dart';

/// Builds the table P-256 signing and verification use, about 15 ms of work
/// that otherwise lands on the first proof.
///
/// Call it where a stall goes unnoticed, such as during a splash screen.
/// Calling it again costs next to nothing.
void dpopWarmUp() {
  p256().G * BigInt.one;
}
