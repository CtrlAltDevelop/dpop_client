import 'dpop_algorithm.dart';
import 'dpop_challenge.dart';
import 'dpop_nonce_issuer.dart';
import 'dpop_proof_validator.dart';
import 'dpop_replay_store.dart';

/// Why [validateDPoPRequest] refused a request.
enum DPoPRequestProblem {
  /// No `DPoP` header.
  missingProof,

  /// More than one `DPoP` header (RFC 9449 §4.3).
  multipleProofs,

  /// An access token was required and there is no `Authorization` header.
  missingAuthorization,

  /// `Authorization` is not `DPoP <token>`, a `Bearer` downgrade included.
  wrongScheme,

  /// The proof failed; see [DPoPRequestValidation.proof].
  invalidProof,
}

/// The outcome of [validateDPoPRequest].
class DPoPRequestValidation {
  /// Creates a result. Built by [validateDPoPRequest].
  const DPoPRequestValidation({
    this.problem,
    this.proof,
    this.accessToken,
    this.challenge,
  });

  /// What is wrong, or `null` for a request that passed.
  final DPoPRequestProblem? problem;

  /// The proof's own result, or `null` if the request never got that far.
  final DPoPProofValidation? proof;

  /// The token of the `Authorization: DPoP` header, if there was one. Its
  /// signature, expiry and scope are **still yours to check**.
  final String? accessToken;

  /// The `WWW-Authenticate` challenge to answer with, `null` when valid. For
  /// `use_dpop_nonce`, send a `DPoP-Nonce` header with it.
  final DPoPChallenge? challenge;

  /// Whether the request passed every check.
  bool get isValid => problem == null;
}

/// Checks a whole incoming request: exactly one `DPoP` header, the token
/// under the `DPoP` scheme, the proof, and that the two share a key.
///
/// [headers] are matched case-insensitively. With [requireAccessToken] (a
/// resource server) the token is bound to the proof's key through its
/// `cnf.jkt`; for an opaque token pass the `jkt` your introspection returned
/// as [expectedJkt]. Pass `requireAccessToken: false` at a token endpoint.
/// The other parameters are those of [validateDPoPProof].
///
/// The access token is **not verified**: check its signature, issuer, expiry
/// and scope yourself before trusting `cnf.jkt` or anything else in it.
DPoPRequestValidation validateDPoPRequest({
  required String method,
  required Uri url,
  required Map<String, String> headers,
  bool requireAccessToken = true,
  String? expectedJkt,
  String? nonce,
  DateTime? now,
  Duration maxAge = const Duration(seconds: 60),
  Duration clockSkew = const Duration(seconds: 5),
  DPoPReplayStore? replayStore,
  DPoPNonceIssuer? nonceIssuer,
  Set<DPoPAlgorithm>? allowedAlgorithms,
}) {
  DPoPRequestValidation refuse(
    DPoPRequestProblem problem,
    DPoPErrorCode? error, {
    DPoPProofValidation? proof,
    String? accessToken,
  }) =>
      DPoPRequestValidation(
        problem: problem,
        proof: proof,
        accessToken: accessToken,
        challenge: DPoPChallenge.build(
          error: error,
          algorithms: allowedAlgorithms ?? DPoPAlgorithm.values,
        ),
      );

  List<String> valuesOf(String name) => <String>[
        for (final MapEntry<String, String> e in headers.entries)
          if (e.key.toLowerCase() == name) e.value.trim(),
      ];

  // A JWT holds no comma, so one means a server joined repeated headers.
  final List<String> proofs = <String>[
    for (final String value in valuesOf('dpop')) ...value.split(','),
  ];
  final List<String> authorizations = valuesOf('authorization');
  final RegExpMatch? match = authorizations.length == 1
      ? _dpopAuthorization.firstMatch(authorizations.single)
      : null;
  final String? token = match?[1];

  if (requireAccessToken && token == null) {
    return authorizations.isEmpty
        ? refuse(DPoPRequestProblem.missingAuthorization, null)
        : refuse(DPoPRequestProblem.wrongScheme, DPoPErrorCode.invalidToken);
  }
  if (proofs.length != 1 || proofs.single.trim().isEmpty) {
    return refuse(
      proofs.length > 1
          ? DPoPRequestProblem.multipleProofs
          : DPoPRequestProblem.missingProof,
      DPoPErrorCode.invalidDpopProof,
      accessToken: token,
    );
  }

  final DPoPProofValidation result = validateDPoPProof(
    proofs.single.trim(),
    method: method,
    url: url,
    accessToken: token,
    nonce: nonce,
    now: now,
    maxAge: maxAge,
    clockSkew: clockSkew,
    expectedJkt: expectedJkt,
    requireTokenBinding: requireAccessToken && expectedJkt == null,
    replayStore: replayStore,
    nonceIssuer: nonceIssuer,
    allowedAlgorithms: allowedAlgorithms,
  );
  if (result.isValid) {
    return DPoPRequestValidation(proof: result, accessToken: token);
  }
  final bool onlyNonce = result.problems.every(
    (DPoPProofProblem p) => p == DPoPProofProblem.nonceMismatch,
  );
  return refuse(
    DPoPRequestProblem.invalidProof,
    onlyNonce
        ? DPoPErrorCode.useDpopNonce
        : result.problems.contains(DPoPProofProblem.keyMismatch)
            ? DPoPErrorCode.invalidToken
            : DPoPErrorCode.invalidDpopProof,
    proof: result,
    accessToken: token,
  );
}

final RegExp _dpopAuthorization = RegExp(
  r'^DPoP +([A-Za-z0-9._~+/-]+=*)$',
  caseSensitive: false,
);
