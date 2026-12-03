# NonceLeak

**Breaking ECDSA from biased signature nonces: attack, audit, and fix.**

A CNS internal project. NonceLeak shows a real class of cryptographic failure.
When an ECDSA signer's one-time random number (the *nonce*) is even slightly
predictable, an attacker who sees only the **public** signatures can recover the
signer's **private key**. The project implements the real attack (the Hidden
Number Problem solved with LLL lattice reduction), a defensive auditing tool,
the ability to forge signatures once the key is out, and the RFC 6979 fix.

It reproduces, in simulation, the Sony PlayStation 3 key leak (2010), the
Android Bitcoin wallet thefts (2013), TPM-FAIL and Minerva (2019), and PuTTY
**CVE-2024-31497** (2024).

Both the top-bit bias (the PuTTY shape) and the bottom-bit bias (truncating RNG
wrappers) are covered, and nonce reuse (the PS3 shape) is recovered algebraically
from two signatures.

## Get the code

```
git clone https://github.com/prajyotkotekar/NonceLeak.git
cd NonceLeak
py test_noncelib.py
```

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
1. **Build a leaky signer.** Pick a curve, which bits leak (top or bottom) and
   how many, and how many signatures the attacker collects. Click *Generate*.
2. **Run the lattice attack.** It recovers the private key from the public
   signatures and shows it matches the real key.
3. **Forge a signature.** Type any message and sign it as the victim; it
   verifies under their public key.
4. **Run NonceAudit.** The defensive tool judges the batch on its own and flags
   it as vulnerable.
5. **Apply the RFC 6979 fix.** Re-signs with deterministic nonces; run the
   attack again and it now **fails**.
6. **Reuse one nonce instead.** The Sony PS3 mistake, broken instantly from two
   signatures (verdict CRITICAL).

### Terminal demo (fallback that always works)
```
py demo_terminal.py
```
or double-click **`run_terminal.bat`**. Options:
```
py demo_terminal.py --curve secp256k1 --leak 32 --sigs 14
py demo_terminal.py --curve p256 --leak 40 --sigs 10
py demo_terminal.py --bias lsb --leak 40 --sigs 10
```
The `--bias` option chooses which nonce bits leak: `msb` (top bits, the default
and the PuTTY shape) or `lsb` (bottom bits, from truncating RNG wrappers).

### Tests
```
py test_noncelib.py
```
Runs 43 correctness tests (EC math and edge cases, ECDSA, RFC 6979, LLL, the
attack on both curves and both bias directions, forgery, nonce-reuse recovery
including low-s normalisation, and the audit). Expected: `43 passed, 0 failed`.

## What the parameters mean

- **Leaked nonce bits** is how many bits of every nonce are fixed by a faulty
  RNG. More leaked bits means an easier attack and fewer signatures needed.
- **Which bits leak** is the top bits (MSB) or the bottom bits (LSB). Both are
  fatal; the lattice setup folds the LSB case into the same problem.
- **Signatures** is how many public signatures the attacker has. A rule of thumb
  for reliable recovery is `signatures ≈ 1.6 × 256 / leaked_bits`; the library
  exposes this as `noncelib.estimate_signatures(curve, leak)`.

## Files

| File | Purpose |
|---|---|
| `noncelib.py` | Core library: EC arithmetic, ECDSA, RFC 6979, integer LLL, the attack, forgery, NonceAudit |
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
unusually short vector, which **LLL** finds. A bottom-bit leak is the same
problem after dividing out the known power of two, so one lattice handles both.
We use an exact integer LLL (Cohen, Algorithm 2.6.3) so there is no
floating-point error even with 256-bit numbers.

## Security note

This is an educational demonstration on keys generated locally for the demo. It
does not attack anyone else's keys, and the only "defence bypassed" is a nonce
bias we deliberately introduce. The defensive takeaway is real: always use
RFC 6979 (or RFC 8032 / Ed25519) deterministic nonces.

## License

Released under the [MIT License](LICENSE).

