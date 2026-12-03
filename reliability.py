"""Reliability sweep: run each (leak, m) config several times on random keys."""
import noncelib as nl

c = nl.SECP256K1
TRIALS = 5

for leak, m in [(64, 6), (48, 8), (32, 12), (24, 18), (20, 22), (16, 28)]:
    ok = 0
    tsum = 0.0
    for _ in range(TRIALS):
        d, Q = nl.keygen(c)
        sigs = nl.collect_signatures_biased(c, d, num=m, leak_bits=leak)
        res = nl.attack(c, sigs, leak, Q=Q)
        ok += int(res.success and res.recovered_d == d)
        tsum += res.seconds
    print(f"leak={leak:>3} m={m:>3} dim={m+1:>3}  "
          f"success {ok}/{TRIALS}  avg {tsum/TRIALS:5.2f}s")
