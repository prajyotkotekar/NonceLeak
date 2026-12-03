# NonceLeak

**Breaking ECDSA via biased signature nonces — attack, audit, and fix.**

A CNS internal project. NonceLeak demonstrates a real class of cryptographic
failure: when an ECDSA signer's one-time random number (the *nonce*) is even
slightly predictable, an attacker who sees only the **public** signatures can
recover the signer's **private key**. The project implements the real attack
(Hidden Number Problem solved with LLL lattice reduction), a defensive auditing
tool, and the RFC 6979 fix.

Real-world cases this reproduces in simulation: Sony PlayStation 3 (2010),
Android Bitcoin wallets (2013), TPM-FAIL & Minerva (2019), and PuTTY
**CVE-2024-31497** (2024).

## No installation needed

Everything uses the **Python standard library only** (Python 3.8+). No `pip
install`, no GPU, no internet. You only need Python.

## How to run

### Web demo (recommended for the presentation)
```
py app.py
```
Then open the URL it prints (default `http://127.0.0.1:8000`). On Windows you
can just double-click **`run_web.bat`**.

Flow in the browser:
1. **Create a vulnerable wallet** — pick a curve, how many nonce bits leak, and
   how many signatures the attacker collects. Click *Generate*.
2. **Run lattice attack** — recovers the private key from the public signatures
   and shows it matches the real key.
3. **Run NonceAudit** — the defensive tool flags the signatures as vulnerable.
4. **Apply RFC 6979 fix** — re-signs with deterministic nonces; run the attack
   again and it now **fails**.
5. **Simulate nonce reuse** — the Sony-PS3 mistake, broken instantly from 2
   signatures (verdict CRITICAL).

### Terminal demo (fallback — always works)
```
py demo_terminal.py
```
or double-click **`run_terminal.bat`**. Options:
```
py demo_terminal.py --curve secp256k1 --leak 32 --sigs 14
py demo_terminal.py --curve p256 --leak 40 --sigs 10
```

### Tests
```
py test_noncelib.py
```
Runs 28 correctness tests (EC math, ECDSA, RFC 6979, LLL, the attack on both
curves, nonce-reuse recovery, and the audit). Expected: `28 passed, 0 failed`.

## What the parameters mean

- **Leaked nonce bits** — how many top bits of every nonce are forced to 0 (a
  faulty RNG). More leaked bits = easier attack = fewer signatures needed.
- **Signatures** — how many public signatures the attacker has. Rule of thumb
  for reliable recovery: `signatures ≈ 1.6 × 256 / leaked_bits`.

## Files

| File | Purpose |
|---|---|
| `noncelib.py` | Core library: EC arithmetic, ECDSA, RFC 6979, integer LLL, the attack, NonceAudit |
| `app.py` | Web backend (stdlib `http.server`) + JSON API |
| `templates/index.html`, `static/` | Web UI |
| `demo_terminal.py` | Narrated terminal demo |
| `test_noncelib.py` | Correctness test suite |
| `gen_benchmark.py`, `results/benchmark.json` | Phase-transition chart data |
| `debug_attack.py`, `reliability.py` | Development scripts (timing / success-rate sweeps) |
| `paper/` | The technical paper |
| `CLAUDE.md` | Project context & decisions log |

## How the attack works (short version)

Each ECDSA signature gives `k_i = u_i + t_i·d (mod n)`, where `d` is the private
key and `k_i` is that signature's nonce. If every `k_i` is small (top bits
leaked), these equations become a **Hidden Number Problem**: a hidden value `d`
consistent with many "small" residues. Encoded as a lattice, the solution is an
unusually short vector, which **LLL** finds. We use an exact integer LLL
(Cohen, Algorithm 2.6.3) so there is no floating-point error even with 256-bit
numbers.

## Security note

This is an educational demonstration on keys generated locally for the demo. It
does not attack anyone else's keys, and the only "defence bypassed" is a nonce
bias we deliberately introduce. The defensive takeaway is real: always use
RFC 6979 (or RFC 8032 / Ed25519) deterministic nonces.
