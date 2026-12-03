# NonceLeak

**Breaking ECDSA from biased signature nonces: attack, audit, and fix.**

A CNS (Cryptography & Network Security) internal project. NonceLeak shows a
real class of cryptographic failure. When an ECDSA signer's one-time random
number (the *nonce*) is even slightly predictable, an attacker who sees only
the **public** signatures can recover the signer's **private key**. This repo
implements the real attack (the Hidden Number Problem solved with LLL lattice
reduction), a defensive auditing tool, the ability to forge signatures once
the key is out, and the RFC 6979 fix.

It reproduces, in simulation, the Sony PlayStation 3 key leak (2010), the
Android Bitcoin wallet thefts (2013), TPM-FAIL and Minerva (2019), and PuTTY
**CVE-2024-31497** (2024). Both the top-bit bias (the PuTTY shape) and the
bottom-bit bias (truncating RNG wrappers) are covered, and nonce reuse (the
PS3 shape) is recovered algebraically from two signatures.

This README is written so a teammate who has never seen the project can read
it end to end and understand the cryptography, run every part of the demo,
and find their way around the code. If you only have five minutes, read
[What this project does](#what-this-project-does) and
[Running the demos](#running-the-demos); everything else is reference
material for when you need it.

## Contents

- [What this project does](#what-this-project-does)
- [Background: ECDSA and why the nonce matters](#background-ecdsa-and-why-the-nonce-matters)
- [The attack: Hidden Number Problem and LLL](#the-attack-hidden-number-problem-and-lll)
- [The defence: NonceAudit and RFC 6979](#the-defence-nonceaudit-and-rfc-6979)
- [Real-world incidents](#real-world-incidents)
- [Getting the code](#getting-the-code)
- [Running the demos](#running-the-demos)
- [Project layout](#project-layout)
- [Core library reference (`noncelib.py`)](#core-library-reference-noncelibpy)
- [Web API reference (`app.py`)](#web-api-reference-apppy)
- [Benchmark results](#benchmark-results)
- [The paper and the slide deck](#the-paper-and-the-slide-deck)
- [Glossary](#glossary)
- [FAQ and troubleshooting](#faq-and-troubleshooting)
- [Security note](#security-note)
- [Contributing](#contributing)
- [References](#references)
- [License](#license)

## What this project does

ECDSA (Elliptic Curve Digital Signature Algorithm) is the signature scheme
behind Bitcoin, Ethereum, SSH, TLS certificates, and most modern software
signing. Every time it signs a message, it draws one secret, one-time random
number called the **nonce** (written `k`). The scheme's security proof
assumes `k` is uniform and unknown to everyone but the signer.

In practice, RNG bugs, hardware side channels, and bad library defaults have
repeatedly violated that assumption, and the consequence is not "a bit
weaker", it is total: an attacker who only ever sees public signatures can
solve for the private key. This project builds that attack for real, from
scratch, on real elliptic curves, with no shortcuts and no simulated numbers.
Three things come out of the same core library:

1. **The attack.** Given a batch of signatures whose nonces leak a known
   number of bits (top bits or bottom bits), recover the private key `d` by
   modelling the signatures as a Hidden Number Problem and solving it with
   lattice reduction (LLL).
2. **The defence (NonceAudit).** Given only signatures and a public key (no
   insider knowledge of how they were generated), decide whether the batch is
   `SAFE`, `VULNERABLE` (a lattice attack recovers the key), or `CRITICAL`
   (two signatures reused the same nonce, which is even easier to break).
3. **The fix.** Re-sign with RFC 6979 deterministic nonces, derived from the
   private key and the message hash through an HMAC-based construction, and
   show that the exact same attack now fails.

Everything runs on the Python standard library only. No `pip install`, no
GPU, no SageMath, no internet connection. That was a deliberate choice: a
live demo should never fail because of an environment problem.

## Background: ECDSA and why the nonce matters

If you already know ECDSA, skip to
[the attack](#the-attack-hidden-number-problem-and-lll). If you don't, here is
everything you need from scratch.

### The actors

- A **curve** is a fixed, public mathematical object: a set of points
  satisfying `y^2 = x^3 + a*x + b (mod p)`, plus a base point `G` and a prime
  order `n`. This project implements two real curves: **secp256k1** (used by
  Bitcoin and Ethereum) and **NIST P-256** (used in TLS and passports). Both
  have `n` about 256 bits.
- A **private key** `d` is a random integer in `[1, n-1]`. It never leaves
  the signer.
- A **public key** `Q` is the point `d * G` (scalar multiplication of the
  base point by the private key). Anyone can compute what `Q` should be from
  `d`, but going backwards, recovering `d` from `Q`, is believed to be
  computationally infeasible for a well-chosen curve. This hardness
  assumption is called the elliptic-curve discrete logarithm problem
  (ECDLP), and it is the only thing standing between a public key and the
  private key it belongs to under normal conditions.

### Signing a message

To sign a message `m` with private key `d`:

1. Hash the message: `h = SHA-256(m)`, truncated to the bit length of `n`.
2. Pick a nonce `k`, a fresh secret integer in `[1, n-1]`. This is the value
   this whole project is about.
3. Compute the point `k * G` and take its x-coordinate: `r = x(k*G) mod n`.
4. Compute `s = k^-1 * (h + r*d) mod n`.
5. The signature is the pair `(r, s)`. It is sent alongside the message; `k`
   and `d` are never revealed.

To verify `(r, s)` against public key `Q`, a verifier recomputes a point
from `r`, `s`, `h`, and `Q` alone (no private key needed) and checks that its
x-coordinate equals `r`. The matching code is `noncelib.sign_with_nonce` and
`noncelib.verify`.

### Why the nonce has to be perfect

Look at the signing equation again: `s = k^-1 * (h + r*d) mod n`. Rearranged,
this says `k = (h + r*d) * s^-1 mod n`, i.e. `k` and `d` are linearly related
once you know `r`, `s`, and `h`, all of which are public. If `k` were ever
fully known, `d` would fall out immediately by rearranging that one
equation. So `k` absolutely cannot leak. The scheme is designed so `k` is
drawn uniformly at random from the full range, with every one of its ~256
bits unpredictable to an outside observer.

What this project demonstrates is that `k` does not need to leak completely
to be fatal. It only needs to leak partially, and it needs to do so in more
than one signature. That is the whole attack in one sentence, and the rest
of this README is about how that partial leak is exploited.

## The attack: Hidden Number Problem and LLL

### The setup

Suppose an attacker has `m` signatures from the same signer, and suppose
every nonce `k_i` has `L` bits leaked (either the top `L` bits are always 0,
the MSB case, or the bottom `L` bits are always 0, the LSB case, both are
supported). From the signing equation, each signature gives:

```
k_i = u_i + t_i * d  (mod n)      where   t_i = r_i / s_i,   u_i = h_i / s_i
```

Every quantity on the right except `d` is computable from the public
signature alone. If `k_i` were unconstrained this equation would be useless
(one equation, two unknowns per signature). But because `k_i` is known to be
*small* (its top or bottom `L` bits are fixed), this turns into an instance
of the **Hidden Number Problem (HNP)**: find the single hidden value `d`
that makes every `k_i` small simultaneously. With enough signatures, there is
exactly one `d` that works, and the equations become rigid enough to pin it
down.

### Turning it into a lattice problem

The Hidden Number Problem is solved by building a **lattice**, a grid of
integer points generated by integer combinations of a chosen set of basis
vectors, such that the short vectors in that lattice correspond to solutions
of the HNP. Concretely (see `noncelib._build_hnp_basis`):

- Eliminate `d` between pairs of signatures to get, for every signature
  except a chosen pivot, `k_i ≈ A_i * k_pivot + c_i (mod n)` where `A_i` and
  `c_i` are public.
- Build an `(m+1)-dimensional` integer basis (a Kannan embedding) whose
  rows encode these relations plus the modulus `n` on the diagonal, and
  one extra "embedding" row carrying a weight `K = 2^(256-L)`, the bound on
  how large a leaked-bit nonce can be.
- The vector `(-k_0, -k_1, ..., -k_{m-1}, K)` is a lattice vector, and
  because every `k_i < K`, it is **unusually short** compared to a random
  vector in the same lattice, which typically has entries of size `n` (far
  larger than `K` once a few bits have leaked).

### Finding the short vector

A lattice reduction algorithm takes a "bad" (skewed, long-vectored) basis and
produces an equivalent basis (same lattice, same determinant) whose vectors
are shorter and closer to orthogonal. This project implements **LLL**
(Lenstra, Lenstra, Lovász) from scratch as exact **integer** arithmetic
(`noncelib.lll_reduce`, Cohen's Algorithm 2.6.3), not floating point. Integer
LLL avoids two real failure modes that were hit and fixed during
development: floating-point Gram-Schmidt loses precision catastrophically on
256-bit entries, and exact-rational LLL (tracking exact fractions) is correct
but too slow for a live demo.

Once the basis is reduced, the implementation scans the result for a row
carrying the embedding weight `±K` in its last column. If found, that row's
other entries are candidate `k_i` values; each is converted back to a
candidate `d`, and the candidate is accepted once it is checked against the
public key `Q = d*G` (or, if no public key is available, by testing that
every nonce it implies is small). This is `noncelib.attack`, and it retries
automatically with a rotated pivot signature and a stronger reduction
parameter (`delta = 99/100` instead of the default `3/4`) if the first,
cheaper pass does not find a hit, so marginal cases still succeed without
slowing down the common case.

### How many signatures does it take

There is a hard floor: with `L` bits leaked per nonce out of `bits` total,
you need at least `bits / L` signatures just to pin down enough information
(the "information-theoretic minimum"). In practice LLL needs a bit more than
that floor to make the target vector the *strictly* shortest one in the
lattice. The rule of thumb this project found by experiment is:

```
signatures ≈ 1.6 × bits / leaked_bits
```

exposed as `noncelib.estimate_signatures(curve, leak_bits)`. See
[Benchmark results](#benchmark-results) for the measured numbers behind
this.

### Nonce reuse: the even worse case

If the exact same `k` is used for two different messages (not just biased,
literally identical), the two signatures share the same `r` (since `r`
depends only on `k`), and `d` falls out of two linear equations with no
lattice needed at all:

```
k = (h1 - h2) / (s1 - s2)  (mod n)
d = (s1*k - h1) / r1       (mod n)
```

This is `noncelib.recover_from_reuse`, and it is exactly the Sony PlayStation
3 bug from 2010: the PS3's firmware signer used a constant nonce for every
signature, and two leaked signatures were enough to recover Sony's private
key outright.

### Forging a signature once the key is out

Recovering `d` is not an academic trophy. Once it is known, the attacker can
sign *anything* and have it verify under the victim's real public key:
`noncelib.forge_signature` takes the recovered key and an arbitrary message,
signs it with a fresh RFC 6979 nonce (so the forgery itself looks perfectly
ordinary), and the result passes `noncelib.verify` against `Q`. Both demos
show this step explicitly, because it is the part that makes the attack
matter: a leaked key means arbitrary future signatures, not just a one-time
compromise.

## The defence: NonceAudit and RFC 6979

### NonceAudit

`noncelib.audit` takes a batch of signatures and a public key and returns a
verdict without any inside knowledge of how the nonces were generated:

1. **Check for reuse first.** Any two signatures sharing an `r` value is
   instant, certain compromise: verdict `CRITICAL`, key recovered
   algebraically, no lattice needed.
2. **Probe plausible leak levels.** If no reuse is found, the audit tries the
   lattice attack across an ascending ladder of leak sizes (both MSB and
   LSB bias), stopping at the first one that recovers the key. The ladder is
   sized to the number of signatures available, and because under-assuming
   the true leak by a few bits still succeeds, the ladder does not need to
   hit the exact true value; it only needs to bracket it. (An earlier version
   of this ladder only tried large leak values and could miss an
   in-between case, such as 40 bits leaked across 10 signatures; this was
   found and fixed, and a regression test locks it in.)
3. **Otherwise, `SAFE`.** No reuse, no lattice recovery across every leak
   level the signature count can support: consistent with full-size,
   unbiased nonces.

### RFC 6979

The fix is to stop trusting a random number generator for the nonce at all.
**RFC 6979** derives `k` deterministically from the private key and the
message hash through an HMAC-DRBG construction (`noncelib.rfc6979_nonce`):
same key and message always produce the same `k`, different messages produce
unrelated-looking `k` values, and critically, there is no RNG in the loop to
have a bug in. A biased or reused nonce becomes structurally impossible. Both
demos re-sign the same messages this way and show the identical attack
failing: `noncelib.attack` returns `success=False`, and `noncelib.audit`
returns `SAFE`.

## Real-world incidents

| Year | Incident | What happened |
|---|---|---|
| 2010 | Sony PlayStation 3 | A constant nonce `k` was reused for every firmware signature. Two signatures gave away Sony's private signing key outright. |
| 2013 | Android Bitcoin wallets | A weak `SecureRandom` implementation repeated nonces across transactions. Private keys were recovered and wallets drained. |
| 2019 | TPM-FAIL and Minerva | Timing side channels in TPM chips and smart cards leaked a handful of nonce bits per signature. Lattice attacks did the rest. |
| 2024 | PuTTY (CVE-2024-31497) | Biased nonces in P-521 ECDSA signing. About 60 client signatures were enough to recover a user's private key. |

Different root causes (firmware bug, broken RNG, hardware side channel,
library bug), the exact same underlying failure.

## Getting the code

```
git clone https://github.com/prajyotkotekar/NonceLeak.git
cd NonceLeak
py test_noncelib.py
```

You need Python 3.8 or newer. On Windows, the launcher scripts call `py`,
which ships with the standard Python installer; on Linux/macOS use `python3`
in place of `py` in every command below. Nothing else needs installing to
run the library, either demo, or the test suite.

## Running the demos

### Web demo (recommended)

```
py app.py
```

or double-click **`run_web.bat`** on Windows. It starts a local server
(default `http://127.0.0.1:8000`, picking the next free port up to 8019 if
busy) and opens it in your browser automatically. Everything in the UI is
backed by the real library: there is no mock data anywhere except the
precomputed benchmark chart (see [Benchmark results](#benchmark-results)).

Flow in the browser:

1. **Build a leaky signer.** Pick a curve, which bits leak (top/MSB or
   bottom/LSB) and how many, and how many signatures the attacker collects.
   Click *Generate*.
2. **Run the lattice attack.** Recovers the private key from the public
   signatures and shows that it matches the real key.
3. **Forge a signature.** Type any message and sign it as the victim; it
   verifies under their public key.
4. **Run NonceAudit.** The defensive tool judges the batch on its own and
   flags it as vulnerable.
5. **Apply the RFC 6979 fix.** Re-signs with deterministic nonces; run the
   attack again and it now fails.
6. **Reuse one nonce instead.** The Sony PS3 mistake, broken instantly from
   two signatures (verdict `CRITICAL`).

### Terminal demo (no browser needed)

```
py demo_terminal.py
```

or double-click **`run_terminal.bat`**. Runs the same six-step story as
narrated text: key generation, biased signing, the attack, the audit, nonce
reuse, and the RFC 6979 fix, in that order, with real numbers at every step.

Options:

```
py demo_terminal.py --curve secp256k1 --leak 32 --sigs 14
py demo_terminal.py --curve p256 --leak 40 --sigs 10
py demo_terminal.py --bias lsb --leak 40 --sigs 10
```

`--bias` chooses which nonce bits leak: `msb` (top bits, the default and the
PuTTY shape) or `lsb` (bottom bits, from truncating RNG wrappers).

### Tests

```
py test_noncelib.py
```

Runs 43 correctness tests with no external test framework: EC arithmetic and
edge cases, ECDSA sign/verify round-trips, RFC 6979 determinism, LLL
correctness, the attack on both curves and both bias directions, signature
forgery, nonce-reuse recovery (including under low-s normalisation, which
some libraries apply), and the audit (including the off-grid regression
above). Expected output: `43 passed, 0 failed` in around 20 to 30 seconds.

### Regenerating the benchmark data (optional)

```
py gen_benchmark.py
```

Re-measures `results/benchmark.json` from scratch (takes a few seconds; the
committed file is already current). `debug_attack.py` and `reliability.py`
are developer scripts used while tuning signature counts and are not part of
the demo flow.

## Project layout

```
NonceLeak/
├── noncelib.py              Core library: everything cryptographic lives here
├── test_noncelib.py         43 correctness tests (no pytest needed)
├── app.py                   Web backend: stdlib http.server + JSON API
├── demo_terminal.py         Narrated terminal walkthrough
├── gen_benchmark.py         Regenerates results/benchmark.json
├── debug_attack.py          Dev script: attack timing across parameters
├── reliability.py           Dev script: success-rate sweep over trials
├── run_web.bat              Windows launcher for the web demo
├── run_terminal.bat         Windows launcher for the terminal demo
├── templates/
│   └── index.html           Web UI markup
├── static/
│   ├── style.css             Web UI styling (light/dark theme)
│   └── app.js                 Web UI logic (calls the JSON API)
├── results/
│   └── benchmark.json        Measured phase-transition data for the chart
├── paper/
│   ├── nonceleak.tex          IEEE-format LaTeX technical paper
│   ├── nonceleak.docx         Word version of the same paper
│   └── build/                 docx-js build tool used to generate the .docx
├── presentation/
│   └── NonceLeak_Presentation.pptx   12-slide deck with speaker notes
├── CLAUDE.md                 Project context, decisions, and progress log
├── README.md                 This file
└── LICENSE                   MIT license
```

## Core library reference (`noncelib.py`)

Everything cryptographic is in this one file, organised into eight numbered
sections (search the file for `# n. <title>` comments to jump straight to a
section). The functions a teammate is most likely to call directly:

| Function | What it does |
|---|---|
| `get_curve(name)` | Returns the `Curve` for `"secp256k1"` or `"p256"` (case/spacing-insensitive). |
| `keygen(curve, d=None)` | Generates (or wraps a given) private key `d` and its public key `Q = d*G`. |
| `hash_msg(curve, message)` | SHA-256 of a message, truncated and reduced mod `n` exactly as ECDSA requires. |
| `sign_with_nonce(curve, d, h, k)` | Raw ECDSA signing with a caller-supplied nonce. Returns `(r, s)`. |
| `verify(curve, Q, h, r, s)` | Standard ECDSA verification. |
| `biased_nonce(curve, leak_bits, bias="msb")` | A faulty nonce with `leak_bits` fixed at the top (`"msb"`) or bottom (`"lsb"`). |
| `rfc6979_nonce(curve, d, h)` | The safe, deterministic nonce (the fix). |
| `collect_signatures_biased(...)` / `collect_signatures_safe(...)` | Convenience batch signers used by both demos. |
| `lll_reduce(basis, delta=(3,4))` | Exact integer LLL lattice reduction. |
| `estimate_signatures(curve, leak_bits)` | Rule-of-thumb signature count for reliable recovery. |
| `attack(curve, sigs, leak_bits, Q=None, bias="msb")` | The full attack: builds the lattice, reduces it, and returns an `AttackResult`. |
| `forge_signature(curve, d, message)` | Signs an arbitrary message with a recovered key. |
| `recover_from_reuse(curve, sig1, sig2, Q=None)` | Instant key recovery from two signatures sharing a nonce. |
| `audit(curve, sigs, Q=None)` | The defensive tool: returns an `AuditReport` with a `SAFE` / `VULNERABLE` / `CRITICAL` verdict. |

Everything else (`point_add`, `scalar_mul`, `inv_mod`, the HNP basis
builder, the nonce-reuse detector) is either curve arithmetic plumbing or an
internal helper; read the docstring at the top of the file for the full
module overview, and read a function's own docstring before calling it.

## Web API reference (`app.py`)

The backend keeps one in-memory scenario (a victim key plus a batch of
signatures) shared across the routes below; it is meant for a single local
demo session, not multi-user or production use. All amounts are sent as hex
strings so large integers never lose precision in JSON. Every handler
returns at least `{"ok": true | false}`.

| Method | Route | Body | Returns |
|---|---|---|---|
| POST | `/api/generate` | `{curve, leak, bias, sigs}` | Creates a victim key and a batch of biased signatures. `curve`: `"secp256k1"` or `"p256"`. `bias`: `"msb"` or `"lsb"`. `sigs`: signature count (2-400). |
| POST | `/api/attack` | `{}` | Runs the lattice attack on the current scenario; `success`, and if true, `recovered`, `true_key`, `match`. |
| POST | `/api/audit` | `{}` | Runs `NonceAudit` on the current scenario; `verdict`, `details`, and the recovered key if any. |
| POST | `/api/fix` | `{}` | Re-signs the same key with RFC 6979 nonces, replacing the stored signatures. |
| POST | `/api/reuse` | `{curve}` | Creates a two-signature nonce-reuse scenario (the PS3 case). |
| POST | `/api/forge` | `{message}` | Signs `message` with whatever key the last successful attack recovered. Errors if no attack has succeeded yet. |
| GET/POST | `/api/benchmark` | (none) | Returns the contents of `results/benchmark.json`. |

`GET /` serves `templates/index.html`; `GET /static/*` serves the CSS/JS. The
server never crashes on a bad request: handler exceptions are caught and
returned as `{"ok": false, "error": "..."}`.

## Benchmark results

Measured on secp256k1 with the exact integer LLL at `delta = 3/4`
(`results/benchmark.json`, regenerable with `gen_benchmark.py`):

| Leaked bits | Signatures used | Lattice dimension | Time | Information-theoretic floor |
|---|---|---|---|---|
| 64 | 6 | 7 | 0.05 s | 4 |
| 48 | 8 | 9 | 0.11 s | 6 |
| 40 | 9 | 10 | 0.19 s | 7 |
| 32 | 13 | 14 | 0.92 s | 8 |
| 28 | 15 | 16 | 1.95 s | 10 |
| 24 | 18 | 19 | 4.54 s | 11 |

The gap between "signatures used" and the "information-theoretic floor" is
the real-world cost of making LLL's job reliable rather than merely
possible; the floor is the absolute minimum amount of information needed,
`ceil(256 / leaked_bits)`, and practice needs roughly 1.6x that. The web
demo's chart plots exactly this data.

## The paper and the slide deck

- **`paper/nonceleak.tex`**: the full IEEE-format technical paper ("How Few
  Leaked Bits Break ECDSA..."), Overleaf-ready with an embedded phase
  transition chart. Compiles standalone, no extra files needed.
- **`paper/nonceleak.docx`**: the same paper in Word format, built with the
  `docx` npm package via `paper/build/gen_docx.js` (run
  `npm install` inside `paper/build/` only if you need to regenerate it).
- **`presentation/NonceLeak_Presentation.pptx`**: a 12-slide deck for
  presenting the project, built around the ECDSA/HNP/LLL terminology used
  throughout this README, with speaker notes giving the plain-language
  explanation for each slide. The title slide has no author name filled in;
  add it before presenting.

Both the paper and the slide deck describe the state of the project as of
the lattice attack, audit, forgery, and both bias directions described
above; if you extend the code, consider updating them too so the written
deliverables stay in sync with what the repo actually does.

## Glossary

- **Nonce (`k`)**: the one-time secret random number drawn fresh for every
  ECDSA signature. Must be uniform and unknown to anyone but the signer.
- **Private key (`d`)**: the signer's long-term secret, a single integer.
- **Public key (`Q`)**: `d * G`, safe to publish, believed computationally
  infeasible to invert back to `d` (the ECDLP).
- **Bias (MSB/LSB)**: a nonce whose top bits (MSB) or bottom bits (LSB) are
  always a known value (usually zero), instead of fully random.
- **Hidden Number Problem (HNP)**: the problem of recovering a hidden value
  from several "noisy" linear relations, each of which reveals that some
  derived quantity is small. ECDSA with biased nonces reduces to this.
- **Lattice**: the set of all integer linear combinations of a chosen set
  of basis vectors; informally, a grid of points in n-dimensional space.
- **LLL (Lenstra-Lenstra-Lovász)**: a polynomial-time algorithm that takes
  a lattice basis and produces an equivalent, shorter, closer-to-orthogonal
  basis. The core computational tool behind the attack.
- **Kannan embedding**: a standard trick for encoding a Closest/Shortest
  Vector Problem instance (here, the HNP) as a plain lattice problem LLL can
  solve directly.
- **RFC 6979**: the standard for deriving ECDSA nonces deterministically
  from the private key and message hash via HMAC, removing the RNG from the
  nonce entirely. The fix this project demonstrates.
- **NonceAudit**: this project's defensive tool, inspects a batch of public
  signatures and reports `SAFE`, `VULNERABLE`, or `CRITICAL`.

## FAQ and troubleshooting

**"Attack FAILED" on the web demo even with biased nonces.** Check that the
signature count matches what `estimate_signatures` recommends for your
chosen leak size; the slider shows a suggested minimum. Too few signatures
for a small leak can genuinely fail, which is expected, not a bug.

**The 24-bit (or smaller) leak case takes a while.** This is real lattice
reduction, not a progress bar, and cost grows quickly as the leak shrinks;
see [Benchmark results](#benchmark-results) for expected timings. 16-bit
leaks and below are outside this project's demonstrated range (would need
BKZ/sieving rather than plain LLL).

**Port 8000 is already in use.** `app.py` automatically tries the next port
up to 8019 and prints whichever one it bound.

**Tests are slow.** Expected: the full suite does real lattice reductions on
256-bit numbers and takes roughly 20-30 seconds, not milliseconds.

**I changed `noncelib.py` and something broke.** Run `py test_noncelib.py`
first; the failing test name usually points straight at the section that
needs fixing, and the file's section comments (`# n. <title>`) make it easy
to find the right part of the module.

## Security note

This is an educational demonstration on keys generated locally for the demo.
It does not attack anyone else's keys, and the only "defence bypassed" is a
nonce bias this project deliberately introduces for its own generated keys.
The defensive takeaway is real and applies broadly: always use RFC 6979 (or
an inherently deterministic scheme like EdDSA/Ed25519) for signature nonces,
and never roll your own nonce generation.

## Contributing

Issues and pull requests are welcome. If you're extending the attack or the
audit, run the full test suite before and after your change, and add a
regression test for anything you fix (see the existing tests for the style:
small, named checks with a clear failure scenario in the test name).

## References

- D. Breitner, N. Heninger, "Biased Nonce Sense: Lattice Attacks against
  Weak ECDSA Signatures in Cryptocurrencies" (2019).
- P. Q. Nguyen, I. E. Shparlinski, "The Insecurity of the Digital Signature
  Algorithm with Partially Known Nonces" (2002), and the follow-up work on
  the Hidden Number Problem.
- T. Pornin, RFC 6979, "Deterministic Usage of the Digital Signature
  Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)"
  (2013).
- H. Cohen, *A Course in Computational Algebraic Number Theory*, Algorithm
  2.6.3 (the integer LLL variant implemented here).
- CVE-2024-31497 (PuTTY biased P-521 ECDSA nonces).

## License

Released under the [MIT License](LICENSE).
