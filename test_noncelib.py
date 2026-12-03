"""
Correctness tests for noncelib.  Run:  python test_noncelib.py
Pure stdlib (no pytest needed) so it runs anywhere.
"""
import sys
import time

import noncelib as nl


PASS = 0
FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")


def test_ec_math():
    print("EC arithmetic")
    for c in (nl.SECP256K1, nl.P256):
        G = nl.generator(c)
        # G on curve
        x, y = G
        lhs = (y * y) % c.p
        rhs = (x * x * x + c.a * x + c.b) % c.p
        check(f"{c.name}: G on curve", lhs == rhs)
        # n*G == identity
        check(f"{c.name}: n*G = O", nl.scalar_mul(c, c.n, G) is None)
        # (n+1)*G == G
        check(f"{c.name}: (n+1)*G = G", nl.scalar_mul(c, c.n + 1, G) == G)
        # 2*G via add == via double
        check(f"{c.name}: 2G consistent",
              nl.point_add(c, G, G) == nl.scalar_mul(c, 2, G))


def test_sign_verify():
    print("ECDSA sign/verify round-trip")
    for c in (nl.SECP256K1, nl.P256):
        d, Q = nl.keygen(c, d=0x1234567890ABCDEF)
        h = nl.hash_msg(c, b"hello world")
        k = nl.rfc6979_nonce(c, d, h)
        r, s = nl.sign_with_nonce(c, d, h, k)
        check(f"{c.name}: valid sig verifies", nl.verify(c, Q, h, r, s))
        check(f"{c.name}: tampered hash fails", not nl.verify(c, Q, (h + 1) % c.n, r, s))
        check(f"{c.name}: wrong key fails",
              not nl.verify(c, nl.keygen(c, d=99)[1], h, r, s))


def test_rfc6979_deterministic():
    print("RFC 6979 determinism")
    c = nl.SECP256K1
    d, _ = nl.keygen(c, d=0xC0FFEE)
    h = nl.hash_msg(c, b"same message")
    k1 = nl.rfc6979_nonce(c, d, h)
    k2 = nl.rfc6979_nonce(c, d, h)
    check("same (key,msg) -> same nonce", k1 == k2)
    h2 = nl.hash_msg(c, b"other message")
    check("different msg -> different nonce", nl.rfc6979_nonce(c, d, h2) != k1)
    check("nonce in range", 1 <= k1 < c.n)


def test_lll_basic():
    print("LLL sanity (integer)")
    # Classic textbook basis; LLL must return short, near-orthogonal vectors.
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    red = nl.lll_reduce(basis)
    def det3(M):
        return (M[0][0]*(M[1][1]*M[2][2]-M[1][2]*M[2][1])
                - M[0][1]*(M[1][0]*M[2][2]-M[1][2]*M[2][0])
                + M[0][2]*(M[1][0]*M[2][1]-M[1][1]*M[2][0]))
    check("LLL preserves lattice volume", abs(det3(basis)) == abs(det3(red)))
    # Shortest reduced vector should be short (norm^2 <= 3 for this lattice).
    norms = [sum(x*x for x in v) for v in red]
    check("LLL finds short vector", min(norms) <= 3)
    # Reduced vectors must still span the SAME lattice (each original is an
    # integer combination of the reduced basis) -- checked via volume above,
    # plus b1 should be a shortest nonzero vector here.
    check("LLL first vector is shortest", sum(x*x for x in red[0]) <= 3)


def test_attack_biased():
    print("Lattice attack on biased nonces (secp256k1)")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0xDEADBEEFCAFEBABE1234567890)
    # Leak 32 top bits -> need ~12-14 signatures; use 14 (fast, reliable).
    sigs = nl.collect_signatures_biased(c, d, num=14, leak_bits=32)
    allok = all(nl.verify(c, Q, s.h, s.r, s.s) for s in sigs)
    check("all biased signatures are valid", allok)
    res = nl.attack(c, sigs, leak_bits=32, Q=Q)
    check("attack recovered the key", res.success and res.recovered_d == d)
    print(f"        -> recovered d == true d  ({res.seconds:.2f}s, dim {res.lattice_dim})")


def test_attack_fewbits():
    print("Lattice attack with fewer leaked bits (24 bits, P-256)")
    c = nl.P256
    d, Q = nl.keygen(c, d=0x1A2B3C4D5E6F7788)
    sigs = nl.collect_signatures_biased(c, d, num=18, leak_bits=24)
    res = nl.attack(c, sigs, leak_bits=24, Q=Q)
    check("24-bit leak recovered on P-256", res.success and res.recovered_d == d)
    print(f"        -> {res.note} ({res.seconds:.2f}s, dim {res.lattice_dim})")


def test_audit_reuse():
    print("Audit: nonce reuse (Sony PS3-style)")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0x5151515151)
    h1 = nl.hash_msg(c, b"message one")
    h2 = nl.hash_msg(c, b"message two")
    k = 0xABCDEF  # SAME nonce reused!
    r1, s1 = nl.sign_with_nonce(c, d, h1, k)
    r2, s2 = nl.sign_with_nonce(c, d, h2, k)
    sigs = [nl.Signature(r1, s1, h1, "message one"),
            nl.Signature(r2, s2, h2, "message two")]
    rep = nl.audit(c, sigs, Q=Q)
    check("reuse flagged CRITICAL", rep.verdict == "CRITICAL")
    check("reuse recovered correct key", rep.recovered_d == d)


def test_audit_safe():
    print("Audit: RFC 6979 safe signatures")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0x9988776655)
    sigs = nl.collect_signatures_safe(c, d, num=14)
    rep = nl.audit(c, sigs, Q=Q)
    check("safe signatures -> SAFE", rep.verdict == "SAFE")


def test_audit_vulnerable():
    print("Audit: biased signatures flagged VULNERABLE")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0x424242424242)
    sigs = nl.collect_signatures_biased(c, d, num=14, leak_bits=32)
    rep = nl.audit(c, sigs, Q=Q)
    check("biased signatures -> VULNERABLE", rep.verdict == "VULNERABLE")
    check("audit recovered correct key", rep.recovered_d == d)


def test_lsb_bias_attack():
    print("Lattice attack on LSB-biased nonces (secp256k1)")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0x0BADC0DE55AA55AA)
    sigs = nl.collect_signatures_biased(c, d, num=14, leak_bits=32, bias="lsb")
    check("every LSB nonce is a multiple of 2^32",
          all(s.k % (1 << 32) == 0 for s in sigs))
    res = nl.attack(c, sigs, leak_bits=32, Q=Q, bias="lsb")
    check("LSB-bias key recovered", res.success and res.recovered_d == d)
    # The wrong bias model must NOT spuriously recover the key.
    wrong = nl.attack(c, sigs, leak_bits=32, Q=Q, bias="msb", max_attempts=1)
    check("MSB model on LSB data does not recover", not wrong.success)


def test_estimate_signatures():
    print("Signature-count estimator")
    c = nl.SECP256K1
    check("more leak -> fewer sigs",
          nl.estimate_signatures(c, 64) < nl.estimate_signatures(c, 16))
    check("floor respected (>= ceil(bits/leak))",
          nl.estimate_signatures(c, 32) >= (c.bits + 31) // 32)
    check("never below 3", nl.estimate_signatures(c, 200) >= 3)


def test_forgery():
    print("Forgery with a recovered key")
    c = nl.SECP256K1
    d, Q = nl.keygen(c)
    sigs = nl.collect_signatures_biased(c, d, num=14, leak_bits=32)
    res = nl.attack(c, sigs, leak_bits=32, Q=Q)
    check("attack recovered key (precondition)", res.success)
    forged = nl.forge_signature(c, res.recovered_d, b"send 1000 coins to mallory")
    check("forged signature verifies under victim public key",
          nl.verify(c, Q, forged.h, forged.r, forged.s))


def test_reuse_s_normalised():
    print("Nonce reuse survives low-s normalisation")
    c = nl.SECP256K1
    d, Q = nl.keygen(c, d=0x7777AAAA7777)
    h1 = nl.hash_msg(c, b"alpha")
    h2 = nl.hash_msg(c, b"beta")
    k = 0x1234567
    r1, s1 = nl.sign_with_nonce(c, d, h1, k)
    r2, s2 = nl.sign_with_nonce(c, d, h2, k)
    s2 = c.n - s2  # a BIP-62 / low-s library would store this instead
    sig1 = nl.Signature(r1, s1, h1, "alpha")
    sig2 = nl.Signature(r2, s2, h2, "beta")
    rec = nl.recover_from_reuse(c, sig1, sig2, Q=Q)
    check("key recovered despite flipped s", rec == d)


def test_ec_edge_cases():
    print("EC arithmetic edge cases")
    c = nl.SECP256K1
    G = nl.generator(c)
    # P + (-P) = O
    negG = (G[0], (-G[1]) % c.p)
    check("P + (-P) = O", nl.point_add(c, G, negG) is None)
    # inv_mod(0) must raise rather than silently return a wrong value
    raised = False
    try:
        nl.inv_mod(0, c.n)
    except ZeroDivisionError:
        raised = True
    check("inv_mod(0) raises", raised)


def test_audit_offgrid_and_lsb():
    print("Audit catches an off-grid leak and an LSB bias")
    c = nl.SECP256K1
    # 40 bits is not a probe anchor and only 10 signatures: the audit must
    # still flag it (regression -- it used to over-assume the leak and miss).
    d, Q = nl.keygen(c, d=0x00C0DEC0DE)
    sigs = nl.collect_signatures_biased(c, d, num=10, leak_bits=40, bias="msb")
    rep = nl.audit(c, sigs, Q=Q)
    check("off-grid 40-bit MSB leak flagged VULNERABLE", rep.verdict == "VULNERABLE")
    check("off-grid audit recovered correct key", rep.recovered_d == d)
    # LSB bias must be caught too.
    d2, Q2 = nl.keygen(c, d=0x00ABCDEF01)
    lsb = nl.collect_signatures_biased(c, d2, num=14, leak_bits=32, bias="lsb")
    rep2 = nl.audit(c, lsb, Q=Q2)
    check("LSB-biased batch flagged VULNERABLE", rep2.verdict == "VULNERABLE")
    check("LSB audit recovered correct key", rep2.recovered_d == d2)


def main():
    t0 = time.time()
    test_ec_math()
    test_sign_verify()
    test_rfc6979_deterministic()
    test_lll_basic()
    test_attack_biased()
    test_attack_fewbits()
    test_audit_reuse()
    test_audit_safe()
    test_audit_vulnerable()
    test_lsb_bias_attack()
    test_estimate_signatures()
    test_forgery()
    test_reuse_s_normalised()
    test_ec_edge_cases()
    test_audit_offgrid_and_lsb()
    print(f"\n{PASS} passed, {FAIL} failed, in {time.time()-t0:.1f}s")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
