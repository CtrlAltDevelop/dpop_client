import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/prime256v1.dart';
import 'package:pointycastle/ecc/ecc_base.dart';
import 'package:pointycastle/ecc/ecc_fp.dart' as fp;

/// P-256 domain parameters whose generator multiplies in Jacobian
/// coordinates, from a precomputed comb — which is the whole cost of signing
/// a proof.
///
/// Internal to the package: not exported from `dpop_client.dart`.
///
/// Two things make it fast, and neither changes what a signature *is*:
///
/// * **Jacobian coordinates.** `pointycastle` holds points in affine form, so
///   every addition and doubling divides — one modular inverse each, the most
///   expensive operation in the field at roughly fifty multiplications, some
///   340 of them for a single `k * G`. Jacobian coordinates defer the
///   division: the ladder runs on multiplications and one inverse converts
///   the result back at the end.
/// * **A fixed-base comb.** The generator never changes, so its multiples can
///   be precomputed once. A Lim–Lee comb of [_combBlocks] blocks spends one
///   doubling and one addition per *row* of the scalar rather than per bit:
///   [_combRows] of each, instead of 256 doublings.
///
/// Measured on the Dart VM, the two together take an ES256 signature from
/// ~2.8 ms to ~0.23 ms: the Jacobian ladder on its own is worth about four
/// times, and the comb the rest.
///
/// `ECDSASigner` still derives `k` (RFC 6979), still computes `r` and `s`,
/// and still decides what a signature is; the only borrowed work is
/// multiplying the generator, whose result is checked against pointycastle's
/// own for random scalars in the tests.
///
/// The same arithmetic also speeds up *verifying* an ES256 signature, which
/// is `u1 * G + u2 * Q`: [verifyP256] takes the first product from the comb
/// and the second from [multiplyPoint], a Jacobian double-and-add with mixed
/// additions that does not divide until the end. Against pointycastle's
/// affine Shamir ladder it is about four times faster; the tests check every
/// verdict against pointycastle's.
///
/// Like `pointycastle` — and like Dart's `BigInt` underneath it — this is not
/// constant-time: the comb row selects a table entry and the arithmetic is
/// variable-time. That is the same exposure the affine path already had, and
/// it is why a key that must resist a local side-channel attacker belongs in
/// a platform keystore behind a `DPoPSigner`, not in Dart memory.
final ECDomainParameters fastP256 = _buildFastP256();

/// How many equal blocks the 256-bit scalar is cut into.
///
/// It has to divide 256, or the top bits would fall outside every block.
/// Eight means 32 rows and a table of 255 points, about 35 KB, built in
/// ~15 ms on the first signature; four would be 64 rows and 15 points, a
/// quarter of the build and a tenth of the memory, for ~0.23 ms a proof
/// instead of ~0.13 ms. Eight is the better trade for anything that signs
/// more than about seventy proofs, which is every client that stays signed
/// in for a while.
const int _combBlocks = 8;

/// The bits per block, and so the number of rows the comb walks: one doubling
/// and at most one addition each.
const int _combRows = 256 ~/ _combBlocks;

/// The comb table: `_table[e]` is the sum of `2^(32j) * G` over the bits `j`
/// set in `e`. Index 0 is the point at infinity and is never read.
///
/// Rooted in pointycastle's own generator, so the table cannot drift from the
/// curve it belongs to, and checked against pointycastle's arithmetic in the
/// tests.
final List<_Affine> _table = _buildCombTable();

/// The field prime, `p`.
final BigInt _p = (fastP256.curve as fp.ECCurve).q!;

/// The cofactor of P-256, which is 1 for every prime-order NIST curve.
final BigInt _domainH = BigInt.one;

ECDomainParameters _buildFastP256() {
  final ECDomainParameters standard = ECCurve_prime256v1();
  final fp.ECPoint g = standard.G as fp.ECPoint;
  return ECDomainParametersImpl(
    standard.domainName,
    standard.curve,
    _FastGenerator(
      standard.curve as fp.ECCurve,
      g.x as fp.ECFieldElement?,
      g.y as fp.ECFieldElement?,
    ),
    standard.n,
    _domainH,
    standard.seed,
  );
}

/// [standard] with a generator that multiplies in Jacobian coordinates, for
/// P-384 and P-521: one modular inverse per `k * G` instead of one per step.
///
/// The curve's `a` must be -3, as it is on every NIST prime curve.
ECDomainParameters jacobianDomain(ECDomainParameters standard) {
  final fp.ECCurve curve = standard.curve as fp.ECCurve;
  final fp.ECPoint g = standard.G as fp.ECPoint;
  return ECDomainParametersImpl(
    standard.domainName,
    curve,
    _JacobianGenerator(
      curve,
      g.x as fp.ECFieldElement?,
      g.y as fp.ECFieldElement?,
    ),
    standard.n,
    _domainH,
    standard.seed,
  );
}

class _JacobianGenerator extends fp.ECPoint {
  _JacobianGenerator(super.curve, super.x, super.y);

  @override
  fp.ECPoint? operator *(BigInt? k) {
    if (k == null || k.sign < 0) {
      throw ArgumentError.value(k, 'k', 'must not be null or negative');
    }
    final fp.ECCurve field = curve as fp.ECCurve;
    final BigInt p = field.q!;
    final (BigInt x, BigInt y, BigInt z) = _multiplyJacobian(
      _Affine.of(this),
      k,
      p,
    );
    if (z.sign == 0) {
      return field.infinity;
    }
    final _Affine point = _toAffine(x, y, z, p);
    return fp.ECPoint(
      field,
      field.fromBigInteger(point.x) as fp.ECFieldElement?,
      field.fromBigInteger(point.y) as fp.ECFieldElement?,
    );
  }
}

/// The curve's generator, multiplying through [_multiplyG].
///
/// Only `*` is overridden: every other operation is pointycastle's, so a
/// point that leaves here behaves exactly like one that never did.
class _FastGenerator extends fp.ECPoint {
  _FastGenerator(super.curve, super.x, super.y);

  @override
  fp.ECPoint? operator *(BigInt? k) {
    if (k == null || k.sign < 0) {
      throw ArgumentError.value(k, 'k', 'must not be null or negative');
    }
    if (k.sign == 0) {
      return curve.infinity as fp.ECPoint?;
    }
    // The comb covers 256 bits, which every scalar on this curve fits in.
    // A larger one is reduced rather than refused: `G` has order `n`, so the
    // point is the same one pointycastle would return.
    final BigInt scalar = k.bitLength > 256 ? k % fastP256.n : k;
    if (scalar.sign == 0) {
      return curve.infinity as fp.ECPoint?;
    }
    return _multiplyG(scalar, curve as fp.ECCurve);
  }
}

/// An affine point as plain integers, which is all the ladder needs.
class _Affine {
  const _Affine(this.x, this.y);

  factory _Affine.of(ECPoint point) =>
      _Affine(point.x!.toBigInteger()!, point.y!.toBigInteger()!);

  final BigInt x;
  final BigInt y;
}

/// `k * G`, a row of the comb at a time.
///
/// Row `i` is the bit `i` of each block, gathered into a [_combBlocks]-bit
/// index into [_table]. Walking the rows from the top costs one doubling and
/// at most one addition each — [_combRows] of them, where reading the scalar
/// bit by bit would cost 256.
fp.ECPoint _multiplyG(BigInt k, fp.ECCurve curve) {
  final List<int> bytes = _bytesOf(k);

  // Jacobian accumulator. Z == 0 is the point at infinity, which lets the
  // leading empty rows be skipped without a special case per iteration.
  BigInt x = BigInt.zero;
  BigInt y = BigInt.one;
  BigInt z = BigInt.zero;

  for (int row = _combRows - 1; row >= 0; row--) {
    if (z.sign != 0) {
      (x, y, z) = _double(x, y, z, _p);
    }
    final int index = _rowOf(bytes, row);
    if (index == 0) {
      continue;
    }
    final _Affine addend = _table[index];
    if (z.sign == 0) {
      (x, y, z) = (addend.x, addend.y, BigInt.one);
    } else {
      (x, y, z) = _addAffine(x, y, z, addend, _p);
    }
  }

  if (z.sign == 0) {
    return curve.infinity as fp.ECPoint;
  }
  final _Affine point = _toAffine(x, y, z, _p);
  return fp.ECPoint(
    curve,
    curve.fromBigInteger(point.x) as fp.ECFieldElement?,
    curve.fromBigInteger(point.y) as fp.ECFieldElement?,
  );
}

/// [k] as 32 big-endian octets, so a bit costs an array index rather than a
/// `BigInt` shift and mask.
List<int> _bytesOf(BigInt k) {
  final List<int> bytes = List<int>.filled(32, 0);
  BigInt remaining = k;
  for (int i = 31; i >= 0 && remaining.sign != 0; i--) {
    bytes[i] = (remaining & _byteMask).toInt();
    remaining >>= 8;
  }
  return bytes;
}

/// The comb index for [row]: bit [row] of every block, block `j` at bit `j`.
int _rowOf(List<int> bytes, int row) {
  int index = 0;
  for (int block = 0; block < _combBlocks; block++) {
    final int bit = block * _combRows + row;
    if ((bytes[31 - (bit >> 3)] >> (bit & 7)) & 1 == 1) {
      index |= 1 << block;
    }
  }
  return index;
}

/// Builds the 255 sums of the block generators `2^(32j) * G`.
///
/// Every entry has to end up affine, since that is what makes each addition
/// in [_multiplyG] the cheap mixed one — and converting means a modular
/// inverse, which at 255 of them would cost more than the first forty
/// signatures. So the entries are built a layer at a time, by how many bits
/// they carry: each one is an entry of the layer below plus a block
/// generator, which means a whole layer can be computed before any of it is
/// needed, and converted with one inverse for the lot (Montgomery's trick).
/// Nine inverses in all, and about 15 ms once, on the first signature.
List<_Affine> _buildCombTable() {
  final List<_Affine> table = List<_Affine>.filled(
    1 << _combBlocks,
    _Affine.of(ECCurve_prime256v1().G),
  );

  // table[1 << j] = 2^(_combRows * j) * G, each one the previous doubled a
  // block's worth of times. These are the only serial steps.
  for (int block = 1; block < _combBlocks; block++) {
    final _Affine previous = table[1 << (block - 1)];
    BigInt x = previous.x;
    BigInt y = previous.y;
    BigInt z = BigInt.one;
    for (int i = 0; i < _combRows; i++) {
      (x, y, z) = _double(x, y, z, _p);
    }
    table[1 << block] = _toAffine(x, y, z, _p);
  }

  for (int bits = 2; bits <= _combBlocks; bits++) {
    final List<int> indices = <int>[];
    final List<BigInt> xs = <BigInt>[];
    final List<BigInt> ys = <BigInt>[];
    final List<BigInt> zs = <BigInt>[];
    for (int e = 3; e < table.length; e++) {
      if (_bitsIn(e) != bits) {
        continue;
      }
      final int lowestBit = e & -e;
      final _Affine rest = table[e ^ lowestBit];
      final (BigInt x, BigInt y, BigInt z) = _addAffine(
        rest.x,
        rest.y,
        BigInt.one,
        table[lowestBit],
        _p,
      );
      indices.add(e);
      xs.add(x);
      ys.add(y);
      zs.add(z);
    }
    final List<BigInt> inverses = _invertAll(zs);
    for (int i = 0; i < indices.length; i++) {
      final BigInt zInv = inverses[i];
      final BigInt zInv2 = (zInv * zInv) % _p;
      table[indices[i]] = _Affine(
        (xs[i] * zInv2) % _p,
        (ys[i] * zInv2 % _p) * zInv % _p,
      );
    }
  }
  return table;
}

/// How many bits [value] has set.
int _bitsIn(int value) {
  int count = 0;
  for (int bit = value; bit != 0; bit >>= 1) {
    count += bit & 1;
  }
  return count;
}

/// The modular inverse of every element of [values], with one inverse and
/// three multiplications apiece — Montgomery's trick.
///
/// Runs the product forward, inverts it once, then walks back peeling one
/// factor off at a time. No element may be zero, which here means no entry
/// of a layer may be the point at infinity: two distinct multiples of `G`
/// never cancel, so none is.
List<BigInt> _invertAll(List<BigInt> values) {
  final List<BigInt> prefixes = List<BigInt>.filled(values.length, BigInt.one);
  BigInt product = BigInt.one;
  for (int i = 0; i < values.length; i++) {
    prefixes[i] = product;
    product = (product * values[i]) % _p;
  }
  BigInt inverse = product.modInverse(_p);
  final List<BigInt> inverses = List<BigInt>.filled(values.length, BigInt.one);
  for (int i = values.length - 1; i >= 0; i--) {
    inverses[i] = (inverse * prefixes[i]) % _p;
    inverse = (inverse * values[i]) % _p;
  }
  return inverses;
}

/// A Jacobian point back in affine form: `x/z^2`, `y/z^3`, one inverse.
_Affine _toAffine(BigInt x, BigInt y, BigInt z, BigInt p) {
  final BigInt zInv = z.modInverse(p);
  final BigInt zInv2 = (zInv * zInv) % p;
  return _Affine((x * zInv2) % p, (y * zInv2 % p) * zInv % p);
}

final BigInt _byteMask = BigInt.from(0xff);
final BigInt _two = BigInt.two;
final BigInt _three = BigInt.from(3);
final BigInt _four = BigInt.from(4);
final BigInt _eight = BigInt.from(8);

/// Doubles a Jacobian point, using the `a == -3` form P-256 allows
/// (`dbl-2001-b`).
(BigInt, BigInt, BigInt) _double(BigInt x, BigInt y, BigInt z, BigInt p) {
  if (y.sign == 0) {
    return (BigInt.zero, BigInt.one, BigInt.zero);
  }
  final BigInt delta = (z * z) % p;
  final BigInt gamma = (y * y) % p;
  final BigInt beta = (x * gamma) % p;
  final BigInt alpha = (_three * ((x - delta) % p) * ((x + delta) % p)) % p;
  final BigInt x3 = (alpha * alpha - _eight * beta) % p;
  final BigInt z3 = (((y + z) * (y + z)) % p - gamma - delta) % p;
  final BigInt y3 =
      (alpha * ((_four * beta - x3) % p) - _eight * gamma * gamma) % p;
  return (x3 % p, y3 % p, z3 % p);
}

/// Adds an affine point to a Jacobian one, `z2 == 1` (`madd-2007-bl`).
(BigInt, BigInt, BigInt) _addAffine(
  BigInt x1,
  BigInt y1,
  BigInt z1,
  _Affine q,
  BigInt p,
) {
  final BigInt z1z1 = (z1 * z1) % p;
  final BigInt u2 = (q.x * z1z1) % p;
  final BigInt s2 = (q.y * z1 * z1z1) % p;
  final BigInt h = (u2 - x1) % p;
  final BigInt r = (_two * (s2 - y1)) % p;

  if (h.sign == 0) {
    // The accumulator already holds this very point, or its negation. A
    // random scalar never lands here, but a chosen one would.
    return r.sign == 0
        ? _double(x1, y1, z1, p)
        : (BigInt.zero, BigInt.one, BigInt.zero);
  }

  final BigInt hh = (h * h) % p;
  final BigInt i = (_four * hh) % p;
  final BigInt j = (h * i) % p;
  final BigInt v = (x1 * i) % p;
  final BigInt x3 = (r * r - j - _two * v) % p;
  final BigInt y3 = (r * ((v - x3) % p) - _two * y1 * j) % p;
  final BigInt z3 = (((z1 + h) * (z1 + h)) % p - z1z1 - hh) % p;
  return (x3 % p, y3 % p, z3 % p);
}

/// `k * q` for an arbitrary point, by Jacobian double-and-add with mixed
/// additions — one modular inverse at the end instead of one per step.
///
/// Returns `null` for the point at infinity, which is what `n * q` is.
/// [k] must not be negative; it is reduced modulo the group order first.
ECPoint? multiplyPoint(ECPoint q, BigInt k) {
  if (k.sign < 0) {
    throw ArgumentError.value(k, 'k', 'must not be negative');
  }
  final BigInt scalar = k % fastP256.n;
  final (BigInt x, BigInt y, BigInt z) = _multiplyJacobian(
    _Affine.of(q),
    scalar,
    _p,
  );
  if (z.sign == 0) {
    return null;
  }
  final _Affine point = _toAffine(x, y, z, _p);
  final fp.ECCurve curve = fastP256.curve as fp.ECCurve;
  return fp.ECPoint(
    curve,
    curve.fromBigInteger(point.x) as fp.ECFieldElement?,
    curve.fromBigInteger(point.y) as fp.ECFieldElement?,
  );
}

(BigInt, BigInt, BigInt) _multiplyJacobian(_Affine q, BigInt k, BigInt p) {
  BigInt x = BigInt.zero;
  BigInt y = BigInt.one;
  BigInt z = BigInt.zero;
  for (int bit = k.bitLength - 1; bit >= 0; bit--) {
    if (z.sign != 0) {
      (x, y, z) = _double(x, y, z, p);
    }
    if ((k >> bit).isOdd) {
      if (z.sign == 0) {
        (x, y, z) = (q.x, q.y, BigInt.one);
      } else {
        (x, y, z) = _addAffine(x, y, z, q, p);
      }
    }
  }
  return (x, y, z);
}

/// Whether `(x, y)` satisfies `y^2 = x^3 - 3x + b` over the P-256 field.
bool _onCurve(BigInt x, BigInt y) {
  if (x.sign < 0 || y.sign < 0 || x >= _p || y >= _p) {
    return false;
  }
  final BigInt b = (fastP256.curve as fp.ECCurve).b!.toBigInteger()!;
  final BigInt right = (x * x % _p * x - _three * x + b) % _p;
  return (y * y) % _p == right;
}

/// Verifies an ES256 signature `(r, s)` over [message] (hashed here with
/// SHA-256) against [key], per FIPS 186-5 §6.4.2.
///
/// Returns `false` — never throws — for a scalar out of `[1, n-1]`, a public
/// key that is the point at infinity or off the curve, and any signature that
/// does not verify.
bool verifyP256(ECPublicKey key, Uint8List message, BigInt r, BigInt s) {
  final BigInt n = fastP256.n;
  if (r.sign <= 0 || r >= n || s.sign <= 0 || s >= n) {
    return false;
  }
  final ECPoint? q = key.Q;
  if (q == null || q.isInfinity) {
    return false;
  }
  final _Affine publicPoint = _Affine.of(q);
  if (!_onCurve(publicPoint.x, publicPoint.y)) {
    return false;
  }

  final BigInt e = _scalarOf(crypto.sha256.convert(message).bytes);
  final BigInt w = s.modInverse(n);
  final BigInt u1 = (e * w) % n;
  final BigInt u2 = (r * w) % n;

  BigInt x;
  BigInt y;
  BigInt z;
  (x, y, z) = _multiplyJacobian(publicPoint, u2, _p);
  if (u1.sign != 0) {
    final ECPoint fromG = (fastP256.G * u1)!;
    final _Affine g = _Affine.of(fromG);
    if (z.sign == 0) {
      (x, y, z) = (g.x, g.y, BigInt.one);
    } else {
      (x, y, z) = _addAffine(x, y, z, g, _p);
    }
  }
  if (z.sign == 0) {
    return false;
  }
  // x / z^2 == r (mod n), tested without the division: the affine x is below
  // p, so it can only be r or, when that still fits, r + n.
  final BigInt zz = (z * z) % _p;
  return (r * zz) % _p == x || (r + n < _p && ((r + n) * zz) % _p == x);
}

BigInt _scalarOf(List<int> bytes) {
  BigInt value = BigInt.zero;
  for (final int byte in bytes) {
    value = (value << 8) | BigInt.from(byte);
  }
  return value;
}

/// Verifies an ECDSA signature `(r, s)` over the hash [digest] on a NIST curve
/// with `a == -3` and a hash no wider than the group order (P-384 with
/// SHA-384, P-521 with SHA-512), both products in Jacobian coordinates.
///
/// [domain] must come from [jacobianDomain] and [q] be a point on its curve.
bool verifyJacobian(
  ECDomainParameters domain,
  ECPoint q,
  List<int> digest,
  BigInt r,
  BigInt s,
) {
  final BigInt n = domain.n;
  if (r.sign <= 0 || r >= n || s.sign <= 0 || s >= n || q.isInfinity) {
    return false;
  }
  final BigInt w = s.modInverse(n);
  final _JacobianGenerator point = _JacobianGenerator(
    domain.curve as fp.ECCurve,
    q.x as fp.ECFieldElement?,
    q.y as fp.ECFieldElement?,
  );
  final ECPoint sum =
      ((domain.G * ((_scalarOf(digest) * w) % n))! + point * ((r * w) % n))!;
  return !sum.isInfinity && sum.x!.toBigInteger()! % n == r;
}
