"""
noncelib.py  --  Core library for NonceLeak
===========================================

Project : NonceLeak -- Lattice-based recovery of ECDSA private keys from
          biased (partially-leaked) signature nonces, plus an auditing defence.

This module is SELF-CONTAINED and uses ONLY the Python standard library so it
runs on any Python 3.8+ with no installation step.

It provides, from scratch and fully tested:
  * Elliptic-curve arithmetic over a prime field (secp256k1, NIST P-256).
  * ECDSA key generation, signing (with an *injectable* nonce), verification.
  * A deliberately vulnerable signer whose nonce leaks `leak` bits, either at
    the top (MSB bias, as in PuTTY CVE-2024-31497) or at the bottom (LSB bias,
    as produced by truncating RNGs and some hardware token drivers).
  * A safe RFC-6979 deterministic-nonce signer (the fix).
  * Construction of the Hidden Number Problem (HNP) lattice.
  * An exact integer LLL lattice-reduction routine.
  * The attack: recover the private key from public signatures alone, with
    retries at a stronger reduction parameter and a rotated pivot.
  * Forgery: sign an attacker-chosen message with the recovered key.
  * NonceAudit: inspect a set of signatures and report whether they are safe.

Nothing here is faked: the attack actually performs lattice reduction and
recovers the real private key, which is then verified against the public key.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from fractions import Fraction
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. Elliptic-curve domain parameters
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Curve:
    """Short-Weierstrass curve  y^2 = x^3 + a*x + b  (mod p), order n, base G."""
    name: str
    p: int          # prime field modulus
    a: int
    b: int
    Gx: int
    Gy: int
    n: int          # order of the base point G
    bits: int       # bit-length of n (nonce size)


SECP256K1 = Curve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    bits=256,
)

P256 = Curve(
    name="NIST P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    Gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    Gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    bits=256,
)

CURVES = {"secp256k1": SECP256K1, "p256": P256, "NIST P-256": P256}


def get_curve(name: str) -> Curve:
    key = name.strip().lower().replace("-", "").replace(" ", "")
    table = {"secp256k1": SECP256K1, "p256": P256, "nistp256": P256}
    if key not in table:
        raise ValueError(f"Unknown curve {name!r}. Use 'secp256k1' or 'p256'.")
    return table[key]


# ---------------------------------------------------------------------------
# 2. Elliptic-curve point arithmetic (affine, with point at infinity = None)
# ---------------------------------------------------------------------------
Point = Optional[Tuple[int, int]]   # None represents the identity (point at infinity)


def inv_mod(x: int, m: int) -> int:
    """Modular inverse using Python's built-in (Python 3.8+)."""
    if x % m == 0:
        raise ZeroDivisionError("0 has no inverse modulo %d" % m)
    return pow(x % m, -1, m)


def point_add(c: Curve, P: Point, Q: Point) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return None  # P + (-P) = identity
    if P == Q:
        if y1 % c.p == 0:
            return None  # 2*P = O for a point of order 2
        # point doubling
        lam = (3 * x1 * x1 + c.a) * inv_mod(2 * y1, c.p) % c.p
    else:
        lam = (y2 - y1) * inv_mod((x2 - x1) % c.p, c.p) % c.p
    x3 = (lam * lam - x1 - x2) % c.p
    y3 = (lam * (x1 - x3) - y1) % c.p
    return (x3, y3)


def scalar_mul(c: Curve, k: int, P: Point) -> Point:
    """Compute k*P via double-and-add. Handles k reduced mod n."""
    k = k % c.n
    if k == 0 or P is None:
        return None
    result: Point = None
    addend: Point = P
    while k:
        if k & 1:
            result = point_add(c, result, addend)
        addend = point_add(c, addend, addend)
        k >>= 1
    return result


def generator(c: Curve) -> Point:
    return (c.Gx, c.Gy)


# ---------------------------------------------------------------------------
# 3. ECDSA
# ---------------------------------------------------------------------------
@dataclass
class Signature:
    r: int
    s: int
    h: int            # the message hash reduced mod n (truncated as in ECDSA)
    msg: str = ""     # original message (demo convenience)
    k: Optional[int] = None  # the nonce actually used (ATTACKER NEVER SEES THIS)


def hash_msg(c: Curve, message: bytes) -> int:
    """ECDSA message digest: SHA-256 truncated to the bit-length of n, mod n."""
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    # Keep the leftmost c.bits bits of the digest (FIPS 186-4 sec. 6.4). The
    # shift must be driven by the digest LENGTH, not by z.bit_length(): a digest
    # that happens to start with a zero bit must still be shifted by the same
    # amount, or two messages would be truncated inconsistently.
    excess = len(digest) * 8 - c.bits
    if excess > 0:
        z >>= excess
    return z % c.n


def keygen(c: Curve, d: Optional[int] = None) -> Tuple[int, Point]:
    """Return (private key d, public key Q = d*G)."""
    if d is None:
        d = secrets.randbelow(c.n - 1) + 1
    Q = scalar_mul(c, d, generator(c))
    return d, Q


def sign_with_nonce(c: Curve, d: int, h: int, k: int) -> Tuple[int, int]:
    """Raw ECDSA signing with a caller-supplied nonce k. Returns (r, s)."""
    k = k % c.n
    if k == 0:
        raise ValueError("nonce k must be non-zero")
    R = scalar_mul(c, k, generator(c))
    assert R is not None
    r = R[0] % c.n
    if r == 0:
        raise ValueError("r == 0, choose a different nonce")
    s = (inv_mod(k, c.n) * (h + r * d)) % c.n
    if s == 0:
        raise ValueError("s == 0, choose a different nonce")
    return r, s


def verify(c: Curve, Q: Point, h: int, r: int, s: int) -> bool:
    """Standard ECDSA verification."""
    if not (1 <= r < c.n and 1 <= s < c.n):
        return False
    w = inv_mod(s, c.n)
    u1 = (h * w) % c.n
    u2 = (r * w) % c.n
    X = point_add(c, scalar_mul(c, u1, generator(c)), scalar_mul(c, u2, Q))
    if X is None:
        return False
    return (X[0] % c.n) == r


# ---------------------------------------------------------------------------
# 4. Nonce generators
# ---------------------------------------------------------------------------
BIAS_MODES = ("msb", "lsb")


def biased_nonce(c: Curve, leak_bits: int, bias: str = "msb") -> int:
    """
    Simulate a faulty RNG that gives away `leak_bits` bits of every nonce.

    bias="msb": the top `leak_bits` bits are always zero, so k is uniform in
    [1, 2^(bits-leak_bits)). This is the shape of CVE-2024-31497 (PuTTY, where
    a P-521 nonce was drawn from 512 bits) and of the Debian/Android RNG bugs.

    bias="lsb": the bottom `leak_bits` bits are always zero, i.e. k is a
    multiple of 2^leak_bits. Truncating or rounding RNG wrappers produce this,
    and it is just as fatal: dividing out the known factor turns it back into
    the same small-unknown problem.
    """
    if bias not in BIAS_MODES:
        raise ValueError("bias must be 'msb' or 'lsb', got %r" % (bias,))
    if not (0 <= leak_bits < c.bits):
        raise ValueError("leak_bits must be in [0, %d)" % c.bits)
    usable = c.bits - leak_bits
    k = secrets.randbits(usable)
    if k == 0:
        k = 1
    if bias == "lsb":
        k <<= leak_bits
    return k


def rfc6979_nonce(c: Curve, d: int, h: int) -> int:
    """
    Deterministic nonce per RFC 6979 (HMAC-DRBG with SHA-256). This is THE FIX:
    the nonce depends on the key and message, is full-size, and is unbiased, so
    no RNG flaw can leak its bits.
    """
    qlen = c.bits
    hlen = 32  # SHA-256 output bytes

    def bits2int(b: bytes) -> int:
        z = int.from_bytes(b, "big")
        extra = len(b) * 8 - qlen
        if extra > 0:
            z >>= extra
        return z

    def int2octets(x: int) -> bytes:
        rlen = (qlen + 7) // 8
        return x.to_bytes(rlen, "big")

    def bits2octets(b: bytes) -> bytes:
        z1 = bits2int(b)
        z2 = z1 % c.n
        return int2octets(z2)

    x = int2octets(d)
    h1 = int2octets(h % c.n)  # h already reduced; RFC uses bits2octets(H(m))
    V = b"\x01" * hlen
    K = b"\x00" * hlen
    K = hmac.new(K, V + b"\x00" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = bits2int(T)
        if 1 <= k < c.n:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# 5. High-level signers used by the demo
# ---------------------------------------------------------------------------
def collect_signatures_biased(
    c: Curve, d: int, num: int, leak_bits: int, prefix: str = "msg",
    bias: str = "msb"
) -> List[Signature]:
    """Produce `num` signatures from a vulnerable signer (leaky nonce)."""
    sigs: List[Signature] = []
    i = 0
    while len(sigs) < num:
        message = f"{prefix}-{i}".encode()
        h = hash_msg(c, message)
        k = biased_nonce(c, leak_bits, bias=bias)
        try:
            r, s = sign_with_nonce(c, d, h, k)
        except ValueError:
            i += 1
            continue
        sigs.append(Signature(r=r, s=s, h=h, msg=message.decode(), k=k))
        i += 1
    return sigs


def collect_signatures_safe(
    c: Curve, d: int, num: int, prefix: str = "msg"
) -> List[Signature]:
    """Produce `num` signatures from a safe signer (RFC 6979 nonce)."""
    sigs: List[Signature] = []
    i = 0
    while len(sigs) < num:
        message = f"{prefix}-{i}".encode()
        h = hash_msg(c, message)
        k = rfc6979_nonce(c, d, h)
        try:
            r, s = sign_with_nonce(c, d, h, k)
        except ValueError:
            i += 1
            continue
        sigs.append(Signature(r=r, s=s, h=h, msg=message.decode(), k=k))
        i += 1
    return sigs


# ---------------------------------------------------------------------------
# 6. Exact LLL lattice reduction (rational arithmetic -> no floating errors)
# ---------------------------------------------------------------------------
def _idot(u: List[int], v: List[int]) -> int:
    return sum(a * b for a, b in zip(u, v))


def lll_reduce(basis: List[List[int]],
               delta: Tuple[int, int] = (3, 4)) -> List[List[int]]:
    """
    Exact INTEGER LLL reduction (Cohen, "A Course in Computational Algebraic
    Number Theory", Algorithm 2.6.3). `delta` is the Lovász parameter as an
    exact rational (numerator, denominator). The default 3/4 is the classic
    value and is the fastest; 99/100 reduces harder and succeeds on a few
    borderline lattices that 3/4 misses. Must satisfy 1/4 < delta < 1.

    Works entirely in exact integer arithmetic via integer Gram-Schmidt
    (tracking the integers d_k = det of the leading Gram submatrix and
    lambda_{i,j} = d_j * mu_{i,j}). This has NO floating-point error and NO
    rational-denominator blow-up, so it reduces correctly even for the very
    large (hundreds of bits) entries that appear in ECDSA lattices.

    `basis` is a list of integer row vectors. Returns a new reduced basis
    (list of integer row vectors), 0-indexed.
    """
    # Work 1-indexed to match the textbook; slot 0 is a dummy.
    dnum, dden = delta
    b = [None] + [[int(x) for x in row] for row in basis]
    n = len(basis)
    lam = [[0] * (n + 1) for _ in range(n + 1)]
    d = [0] * (n + 1)
    d[0] = 1
    d[1] = _idot(b[1], b[1])

    def RED(k: int, l: int):
        if 2 * abs(lam[k][l]) <= d[l]:
            return
        q = round(Fraction(lam[k][l], d[l]))  # nearest integer, exact
        b[k] = [x - q * y for x, y in zip(b[k], b[l])]
        lam[k][l] -= q * d[l]
        for i in range(1, l):
            lam[k][i] -= q * lam[l][i]

    def SWAP(k: int):
        b[k], b[k - 1] = b[k - 1], b[k]
        if k > 2:
            for j in range(1, k - 1):
                lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        lm = lam[k][k - 1]
        B = (d[k - 2] * d[k] + lm * lm) // d[k - 1]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k] * lam[i][k - 1] - lm * t) // d[k - 1]
            lam[i][k - 1] = (B * t + lm * lam[i][k]) // d[k]
        d[k - 1] = B

    k = 2
    kmax = 1
    while k <= n:
        if k > kmax:
            kmax = k
            for j in range(1, k + 1):
                u = _idot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    d[k] = u
            if d[k] == 0:
                raise ValueError("lattice basis vectors are linearly dependent")
        while True:
            RED(k, k - 1)
            if (dden * d[k] * d[k - 2]
                    < dnum * d[k - 1] * d[k - 1] - dden * lam[k][k - 1] ** 2):
                SWAP(k)
                k = max(k - 1, 2)
            else:
                for l in range(k - 2, 0, -1):
                    RED(k, l)
                k += 1
                break
    return [b[i] for i in range(1, n + 1)]


# ---------------------------------------------------------------------------
# 7. The attack: Hidden Number Problem via lattice reduction
# ---------------------------------------------------------------------------
@dataclass
class AttackResult:
    success: bool
    recovered_d: Optional[int] = None
    num_signatures: int = 0
    leak_bits: int = 0
    lattice_dim: int = 0
    seconds: float = 0.0
    note: str = ""


def _tu(c: Curve, sigs: List[Signature], leak_bits: int = 0,
        bias: str = "msb"):
    """
    Return the HNP coefficients for the unknown-nonce equations.

    Every signature gives  k_i = u_i + t_i*d (mod n)  with
    t_i = r_i/s_i and u_i = h_i/s_i.

    With an MSB bias the unknown is k_i itself, bounded by 2^(bits-leak).
    With an LSB bias k_i = 2^leak * j_i, so multiplying through by the inverse
    of 2^leak gives  j_i = u_i' + t_i'*d  with the same bound on j_i. Both
    cases therefore reduce to one lattice problem, and every caller downstream
    can treat the returned (t, u) as "coefficients of a small unknown".
    """
    n = c.n
    scale = 1
    if bias == "lsb" and leak_bits:
        scale = inv_mod(pow(2, leak_bits, n), n)
    t, u = [], []
    for sig in sigs:
        sinv = inv_mod(sig.s, n)
        t.append((sinv * sig.r * scale) % n)
        u.append((sinv * sig.h * scale) % n)
    return t, u


def estimate_signatures(c: Curve, leak_bits: int, margin: float = 1.6) -> int:
    """
    Rule-of-thumb number of signatures for reliable LLL recovery.

    The information-theoretic floor is ceil(bits / leak); in practice LLL needs
    a constant factor more (about 1.6x with delta = 3/4) to make the target the
    strictly shortest vector. Clamped to at least 3, which the lattice needs.
    """
    if leak_bits <= 0:
        raise ValueError("leak_bits must be positive")
    import math
    return max(3, math.ceil(margin * c.bits / leak_bits))


def _build_hnp_basis(c: Curve, sigs: List[Signature], leak_bits: int,
                     bias: str = "msb", pivot: int = 0) -> List[List[int]]:
    """
    Build the HNP lattice as a compact, all-integer basis.

    Each signature gives  k_i = u_i + t_i*d (mod n), with 0 <= k_i < K (after
    the LSB case has been folded in by _tu, so k_i is the small unknown either
    way). Eliminating the shared unknown d against the pivot signature yields,
    for i != pivot:
        k_i == c_i + A_i*k_pivot  (mod n),  A_i = t_i/t_pivot,
                                            c_i = u_i - A_i*u_pivot.
    The private key never appears, so all unknowns stay small (< K) and the
    entries stay ~n (= 2^bits) instead of n^2.

    `pivot` chooses which signature eliminates d. Rotating it gives the attack
    a second lattice to try if the first reduction misses, at no extra cost.

    Kannan-embedding basis, dimension (m+1) x (m+1); the pivot column holds the
    leading 1 / embedding offset and the others hold n on the diagonal.
    """
    n = c.n
    m = len(sigs)
    K = 1 << (c.bits - leak_bits)
    t, u = _tu(c, sigs, leak_bits, bias)
    others = [i for i in range(m) if i != pivot]
    tpinv = inv_mod(t[pivot], n)
    A = {i: (t[i] * tpinv) % n for i in others}
    cc = {i: (u[i] - A[i] * u[pivot]) % n for i in others}

    dim = m + 1
    basis: List[List[int]] = []
    row0 = [0] * dim
    row0[pivot] = 1
    for i in others:
        row0[i] = A[i]
    basis.append(row0)
    for i in others:
        row = [0] * dim
        row[i] = n
        basis.append(row)
    emb = [0] * dim
    for i in others:
        emb[i] = cc[i]
    emb[m] = K
    basis.append(emb)
    return basis


def attack(c: Curve, sigs: List[Signature], leak_bits: int,
           Q: Point = None, bias: str = "msb",
           max_attempts: int = 3) -> AttackResult:
    """
    Recover the private key from the given signatures, assuming each nonce
    gives away `leak_bits` bits (top bits for bias="msb", bottom bits for
    bias="lsb"). If the public key Q is supplied, candidates are verified
    against it (ground truth); otherwise a candidate is accepted when every
    nonce it implies is small.

    The reduction is retried up to `max_attempts` times with a rotated pivot
    signature and a stronger delta, which rescues borderline cases (few spare
    signatures) without slowing the common case: the first attempt is the cheap
    delta = 3/4 and returns immediately when it works.
    """
    import time
    start = time.time()
    n = c.n
    m = len(sigs)
    if m < 2:
        return AttackResult(False, None, m, leak_bits, 0,
                            time.time() - start, "need at least 2 signatures")
    K = 1 << (c.bits - leak_bits)

    # t_i, u_i in the same (bias-folded) convention used to build the lattice.
    t, u = _tu(c, sigs, leak_bits, bias)
    tinv = [inv_mod(ti, n) for ti in t]

    def key_consistent(dd: int) -> bool:
        if not (1 <= dd < n):
            return False
        if Q is not None:
            return scalar_mul(c, dd, generator(c)) == Q
        return all(((u[i] + t[i] * dd) % n) < K for i in range(m))

    def try_candidate(dd: int) -> Optional[int]:
        for cand in (dd % n, (-dd) % n):
            if key_consistent(cand):
                return cand
        return None

    attempts = max(1, min(max_attempts, m))
    plans = []
    for a in range(attempts):
        delta = (3, 4) if a == 0 else (99, 100)
        plans.append((a % m, delta))

    dim = m + 1
    last_note = "lattice did not reveal the key"
    for pivot, delta in plans:
        basis = _build_hnp_basis(c, sigs, leak_bits, bias=bias, pivot=pivot)
        reduced = lll_reduce(basis, delta=delta)
        for row in reduced:
            if abs(row[m]) != K:          # carry the embedding marker only
                continue
            for i in range(m):
                for k_i in (row[i] % n, (-row[i]) % n):
                    if 0 < k_i < K:
                        dd = ((k_i - u[i]) * tinv[i]) % n
                        got = try_candidate(dd)
                        if got is not None:
                            return AttackResult(
                                True, got, m, leak_bits, dim,
                                time.time() - start,
                                "recovered via embedding "
                                "(pivot %d, delta %d/%d)"
                                % (pivot, delta[0], delta[1]))

    return AttackResult(False, None, m, leak_bits, dim,
                        time.time() - start, last_note)


# ---------------------------------------------------------------------------
# 7b. Forgery: once d is known, sign anything (shows the real-world impact)
# ---------------------------------------------------------------------------
def forge_signature(c: Curve, d: int, message: bytes) -> Signature:
    """
    Produce a valid ECDSA signature on `message` with a recovered key `d`.
    Uses an RFC 6979 nonce so the forgery itself is not self-incriminating.
    This is what makes nonce leakage catastrophic: the attacker does not just
    read the key, they can transfer funds or impersonate the victim at will.
    """
    h = hash_msg(c, message)
    k = rfc6979_nonce(c, d, h)
    r, s = sign_with_nonce(c, d, h, k)
    return Signature(r=r, s=s, h=h, msg=message.decode("utf-8", "replace"), k=k)


# ---------------------------------------------------------------------------
# 8. NonceAudit -- the defensive tool
# ---------------------------------------------------------------------------
@dataclass
class AuditReport:
    verdict: str                     # "CRITICAL", "VULNERABLE", or "SAFE"
    reused_nonce: bool = False
    recovered_d: Optional[int] = None
    tested_leak_bits: Optional[int] = None
    details: List[str] = field(default_factory=list)


def _detect_nonce_reuse(sigs: List[Signature]) -> Optional[Tuple[int, int]]:
    """Return indices (i, j) of two signatures sharing the same r (reused k)."""
    seen = {}
    for idx, sig in enumerate(sigs):
        if sig.r in seen:
            return seen[sig.r], idx
        seen[sig.r] = idx
    return None


def recover_from_reuse(c: Curve, s1: Signature, s2: Signature,
                       Q: Point = None) -> Optional[int]:
    """
    If two signatures reuse the nonce (same r), recover d algebraically.

    Subtracting s_i*k = h_i + r*d for the two signatures cancels d:
        k = (h1 - h2) / (s1 - s2)  mod n
    and then  d = (s1*k - h1) / r  mod n.

    Libraries that normalise s to min(s, n - s) can flip the sign of one
    signature, which makes the plain subtraction fail, so the negated form is
    tried as well. When `Q` is given the result is checked against it.
    """
    n = c.n
    if s1.r % n != s2.r % n or s1.r % n == 0:
        return None
    for s2s in (s2.s % n, (-s2.s) % n):
        kden = (s1.s - s2s) % n
        if kden == 0:
            continue
        k = ((s1.h - s2.h) * inv_mod(kden, n)) % n
        if k == 0:
            continue
        d = ((s1.s * k - s1.h) * inv_mod(s1.r, n)) % n
        if not (1 <= d < n):
            continue
        if Q is not None and scalar_mul(c, d, generator(c)) != Q:
            continue
        return d
    return None


def _leak_candidates(c: Curve, m: int, max_probes: int = 7) -> List[int]:
    """
    Leakage levels worth probing given m signatures, smallest first.

    The attack succeeds whenever the *assumed* leak is at or a little below the
    true leak, so the audit does not need to hit the exact value: probing a
    ladder from the smallest leak m can support and stopping at the first hit
    catches any real bias at or above it. The number of rungs is capped so a
    clean (SAFE) batch, which has to try every rung, still finishes quickly.

    The smallest feasible leak is about 1.3 * bits / m (a looser constant than
    the 1.6 rule of thumb, since the audit tolerates under-assuming); below that
    m signatures cannot carry the lattice however the leak is set.
    """
    if m < 2:
        return []
    import math
    lo = max(8, int(math.floor(1.3 * c.bits / m)))
    lo -= lo % 8               # snap down to a multiple of 8
    lo = max(8, lo)
    # Step 8 is safe because under-assuming the leak by up to ~8 bits still
    # recovers, so each rung covers the 8 bits of true leak above it. This
    # spans the whole UI range (16..64) and a couple of larger levels for
    # command-line scenarios, in few enough probes that a SAFE batch stays fast.
    rungs = list(range(lo, 65, 8)) + [96, 128]
    rungs = [L for L in rungs if 0 < L < c.bits]
    return rungs[:max_probes]


def audit(c: Curve, sigs: List[Signature], Q: Point = None) -> AuditReport:
    """
    Inspect a batch of signatures and decide whether they leak the private key.

    Strategy:
      1. Catastrophic nonce reuse (two equal r) -> CRITICAL, recover instantly.
      2. Otherwise mount the lattice attack for the leakage levels the available
         signature count can support. If any succeeds, the set is VULNERABLE.
      3. If nothing recovers the key, report SAFE (consistent with RFC 6979).
    """
    report = AuditReport(verdict="SAFE")
    report.details.append(f"Curve: {c.name}, signatures analysed: {len(sigs)}")

    reuse = _detect_nonce_reuse(sigs)
    if reuse:
        i, j = reuse
        report.reused_nonce = True
        d = recover_from_reuse(c, sigs[i], sigs[j], Q=Q)
        report.verdict = "CRITICAL"
        report.recovered_d = d
        report.details.append(
            f"Nonce REUSE detected between signature #{i} and #{j} "
            f"(identical r). Private key recovered instantly from two signatures."
        )
        return report

    candidates = _leak_candidates(c, len(sigs))
    report.details.append(
        f"Probing leakage levels {candidates} (bounded by signature count), "
        f"testing both MSB and LSB nonce bias."
    )
    for leak in candidates:
        for bias in ("msb", "lsb"):
            res = attack(c, sigs, leak, Q=Q, bias=bias, max_attempts=1)
            if res.success:
                report.verdict = "VULNERABLE"
                report.recovered_d = res.recovered_d
                report.tested_leak_bits = leak
                report.details.append(
                    f"Lattice attack SUCCEEDED assuming >= {leak} leaked nonce "
                    f"bit(s), {bias.upper()} bias, using {len(sigs)} signatures "
                    f"(lattice dim {res.lattice_dim}, {res.seconds:.2f}s). "
                    f"These signatures expose the private key."
                )
                return report

    report.details.append(
        "No key recovery under nonce reuse or lattice analysis. "
        "Consistent with unbiased / RFC 6979 deterministic nonces."
    )
    return report
