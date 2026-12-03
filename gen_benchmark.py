"""
Generate results/benchmark.json: measured attack cost vs leaked bits.
Each row: leaked bits, signatures used, lattice dim, wall-clock seconds,
success flag, and the information-theoretic minimum (ceil(bits/leak)).
Run once:  py gen_benchmark.py
"""
import json
import math
import os

import noncelib as nl

c = nl.SECP256K1
# (leaked bits, signatures) -- safe working points verified earlier.
POINTS = [(64, 6), (48, 8), (40, 9), (32, 13), (28, 15), (24, 18)]

rows = []
for leak, m in POINTS:
    d, Q = nl.keygen(c)
    sigs = nl.collect_signatures_biased(c, d, num=m, leak_bits=leak)
    res = nl.attack(c, sigs, leak, Q=Q)
    row = {
        "leak_bits": leak,
        "signatures": m,
        "lattice_dim": res.lattice_dim,
        "seconds": round(res.seconds, 3),
        "success": bool(res.success and res.recovered_d == d),
        "theory_min_sigs": math.ceil(c.bits / leak),
    }
    rows.append(row)
    print(row)

os.makedirs("results", exist_ok=True)
out = {
    "curve": c.name,
    "bits": c.bits,
    "delta": "3/4",
    "note": "Measured on secp256k1 with exact integer LLL. 'theory_min_sigs' is "
            "the information-theoretic floor ceil(bits/leak); practice needs "
            "roughly 1.6x that for reliable LLL recovery.",
    "rows": rows,
}
with open("results/benchmark.json", "w") as f:
    json.dump(out, f, indent=2)
print("\nWrote results/benchmark.json")
