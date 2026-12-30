import 'dpop_algorithm.dart';
import 'dpop_nonce_issuer.dart';
import 'dpop_proof_validator.dart';

/// A replay store that answers asynchronously: Redis, a database, anything
/// several server processes share.
abstract interface class DPoPAsyncReplayStore {
  /// Records [jti] until [expiresAt], completing with `false` if it is already
  /// held.
  ///
  /// The check and the insert must be one operation, such as Redis
  /// `SET key 1 NX PXAT expiresAt`, or two copies of a proof can both pass.
  Future<bool> add(String jti, {required DateTime expiresAt});
}

/// [validateDPoPProof] with replays checked against a shared [replayStore].
///
/// The parameters are those of [validateDPoPProof]. Only a proof that passes
/// every other check uses up its `jti`; a repeat is
/// [DPoPProofProblem.replayed]. Whatever the store throws is passed on, so an
/// unreachable store never lets a proof through.
///
/// The `jti` is held [clockSkew] past [maxAge], so a store whose clock runs
/// ahead of this server's does not forget it too soon.
Future<DPoPProofValidation> validateDPoPProofAsync(
  String proof, {
  required String method,
  required Uri url,
  required DPoPAsyncReplayStore replayStore,
  String? accessToken,
  String? nonce,
  DateTime? now,
  Duration maxAge = const Duration(seconds: 60),
  Duration clockSkew = const Duration(seconds: 5),
  String? expectedJkt,
  bool requireTokenBinding = false,
  DPoPNonceIssuer? nonceIssuer,
  Set<DPoPAlgorithm>? allowedAlgorithms,
}) async {
  final DPoPProofValidation result = validateDPoPProof(
    proof,
    method: method,
    url: url,
    accessToken: accessToken,
    nonce: nonce,
    now: now,
    maxAge: maxAge,
    clockSkew: clockSkew,
    expectedJkt: expectedJkt,
    requireTokenBinding: requireTokenBinding,
    nonceIssuer: nonceIssuer,
    allowedAlgorithms: allowedAlgorithms,
  );
  if (!result.isValid ||
      await replayStore.add(
        result.claims['jti']! as String,
        expiresAt: DateTime.fromMillisecondsSinceEpoch(
          ((result.claims['iat']! as num) * 1000).floor(),
          isUtc: true,
        ).add(maxAge + clockSkew),
      )) {
    return result;
  }
  return DPoPProofValidation(
    problems: List<DPoPProofProblem>.unmodifiable(<DPoPProofProblem>[
      DPoPProofProblem.replayed,
    ]),
    header: result.header,
    claims: result.claims,
    algorithm: result.algorithm,
    thumbprint: result.thumbprint,
  );
}
