"""
demo_terminal.py -- NonceLeak end-to-end terminal demonstration.

Runs the full story in the terminal with no dependencies:
  1. A victim creates an ECDSA key pair.
  2. A buggy wallet signs messages with BIASED nonces (top bits leak).
  3. The attacker, seeing ONLY public signatures, recovers the private key.
  4. NonceAudit flags the signatures as vulnerable.
  5. Nonce REUSE (Sony PS3-style) is broken instantly from 2 signatures.
  6. The RFC 6979 fix is applied and the same attack now FAILS.

Usage:  py demo_terminal.py            (default: secp256k1, 32-bit leak, 14 sigs)
        py demo_terminal.py --leak 24 --sigs 18 --curve p256
        py demo_terminal.py --bias lsb   (bottom-bit leak instead of top-bit)
"""
import argparse
import time

import noncelib as nl


def hr(title=""):
    print("\n" + "=" * 70)
    if title:
        print(title)
        print("=" * 70)


def short(x, n=20):
    s = hex(x)
    return s if len(s) <= n + 2 else s[: n + 2] + "..."


def main():
    ap = argparse.ArgumentParser(description="NonceLeak terminal demo")
    ap.add_argument("--curve", default="secp256k1", help="secp256k1 or p256")
    ap.add_argument("--leak", type=int, default=32, help="leaked top bits of nonce")
    ap.add_argument("--sigs", type=int, default=14, help="number of signatures")
    ap.add_argument("--bias", default="msb", choices=("msb", "lsb"),
                    help="which nonce bits leak: top (msb) or bottom (lsb)")
    args = ap.parse_args()

    c = nl.get_curve(args.curve)

    where = "top" if args.bias == "msb" else "bottom"
    rec = nl.estimate_signatures(c, args.leak)
    hr("NonceLeak  --  Breaking ECDSA via biased signature nonces")
    print(f"Curve            : {c.name}  ({c.bits}-bit)")
    print(f"Leaked nonce bits: {args.leak}  ({where} {args.leak} bits of every k "
          f"are fixed, {args.bias.upper()} bias)")
    print(f"Signatures given : {args.sigs}  (rule of thumb suggests >= {rec})")
    print("The attacker will see ONLY the public key and the signatures below.")

    # ---- 1. Victim key pair -------------------------------------------------
    hr("STEP 1  Victim generates an ECDSA key pair")
    d, Q = nl.keygen(c)
    print(f"  PRIVATE key d (SECRET)   : {short(d)}")
    print(f"  PUBLIC  key Q = d*G  x   : {short(Q[0])}")
    print("  The attacker knows Q but NOT d.")

    # ---- 2. Vulnerable signing ----------------------------------------------
    hr("STEP 2  A buggy wallet signs messages with BIASED nonces")
    sigs = nl.collect_signatures_biased(c, d, num=args.sigs, leak_bits=args.leak,
                                        bias=args.bias)
    print(f"  Produced {len(sigs)} valid ECDSA signatures. First three:")
    for s in sigs[:3]:
        ok = nl.verify(c, Q, s.h, s.r, s.s)
        print(f"    msg={s.msg:<8} r={short(s.r,14)} s={short(s.s,14)} "
              f"verify={ok}")
    print("  Every signature is cryptographically VALID -- nothing looks wrong.")

    # ---- 3. The attack ------------------------------------------------------
    hr("STEP 3  Attacker recovers the private key from the signatures")
    print("  Building the Hidden Number Problem lattice and running LLL...")
    t0 = time.time()
    res = nl.attack(c, sigs, leak_bits=args.leak, Q=Q, bias=args.bias)
    dt = time.time() - t0
    if res.success:
        print(f"\n  >>> RECOVERED private key d = {short(res.recovered_d)}")
        print(f"  >>> Matches the victim's real key? {res.recovered_d == d}")
        print(f"  >>> Lattice dimension {res.lattice_dim}, time {dt:.2f}s "
              f"({res.note})")
        forged = nl.forge_signature(
            c, res.recovered_d, b"Pay 1000 coins to the attacker")
        ok = nl.verify(c, Q, forged.h, forged.r, forged.s)
        print('  >>> Forged a NEW signature on "Pay 1000 coins to the attacker";')
        print(f"      it verifies under the victim's public key? {ok}")
        print("\n  The attacker now holds the victim's private key and can")
        print("  forge signatures, spend funds, or impersonate the victim.")
    else:
        print(f"  Attack did not recover the key ({res.note}). "
              f"Try more signatures (--sigs).")

    # ---- 4. The defence: NonceAudit -----------------------------------------
    hr("STEP 4  Defence: NonceAudit inspects the same signatures")
    rep = nl.audit(c, sigs, Q=Q)
    print(f"  VERDICT: {rep.verdict}")
    for line in rep.details:
        print(f"    - {line}")

    # ---- 5. Catastrophic nonce reuse ----------------------------------------
    hr("STEP 5  Bonus: nonce REUSE (the Sony PlayStation 3 mistake)")
    h1 = nl.hash_msg(c, b"transfer 10 coins")
    h2 = nl.hash_msg(c, b"transfer 20 coins")
    k = nl.biased_nonce(c, 0)  # full-size but the SAME k used twice
    r1, s1 = nl.sign_with_nonce(c, d, h1, k)
    r2, s2 = nl.sign_with_nonce(c, d, h2, k)
    reused = [nl.Signature(r1, s1, h1, "tx1"), nl.Signature(r2, s2, h2, "tx2")]
    rep2 = nl.audit(c, reused, Q=Q)
    print(f"  Two signatures reuse the SAME nonce (same r = {short(r1,14)}).")
    print(f"  VERDICT: {rep2.verdict}")
    print(f"  Key recovered instantly from just 2 signatures? "
          f"{rep2.recovered_d == d}")

    # ---- 6. The fix ---------------------------------------------------------
    hr("STEP 6  The fix: RFC 6979 deterministic nonces")
    safe = nl.collect_signatures_safe(c, d, num=args.sigs)
    print(f"  Re-signed the same messages with RFC 6979 nonces ({len(safe)} sigs).")
    res2 = nl.attack(c, safe, leak_bits=args.leak, Q=Q, bias=args.bias)
    rep3 = nl.audit(c, safe, Q=Q)
    print(f"  Lattice attack now succeeds? {res2.success}  (expected: False)")
    print(f"  NonceAudit verdict on fixed signatures: {rep3.verdict}")
    print("\n  With unbiased, full-size nonces there is no leakage for the")
    print("  lattice to exploit -- the private key stays secret.")

    hr("Demo complete.")
    print("Attack recovered the key from biased nonces; the RFC 6979 fix stops it.")


if __name__ == "__main__":
    main()
