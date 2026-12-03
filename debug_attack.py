"""Timing + correctness of the attack across parameter choices."""
import noncelib as nl

c = nl.SECP256K1
d, Q = nl.keygen(c, d=0xDEADBEEFCAFEBABE1234567890)

for leak, m in [(64, 6), (32, 12), (24, 16), (16, 24), (8, 45)]:
    sigs = nl.collect_signatures_biased(c, d, num=m, leak_bits=leak)
    res = nl.attack(c, sigs, leak, Q=Q)
    print(f"leak={leak:>3}  m={m:>3}  dim={res.lattice_dim:>3}  "
          f"success={res.success}  correct={res.recovered_d == d}  "
          f"{res.seconds:6.2f}s  {res.note}")
