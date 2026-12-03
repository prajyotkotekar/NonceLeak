# CLAUDE.md — NonceLeak project context

> **Read this file first at the start of every task.** It is the running
> context for the project: what we are building, decisions made, progress, and
> which skill to use for which job. Update it at the end of each task / prompt.

---

## 1. What this project is

**Topic (chosen):** *NonceLeak* — Lattice-based recovery of ECDSA private keys
from biased (partially-leaked) signature nonces, plus a defensive auditing tool.

**Paper title:** *"How Few Leaked Bits Break ECDSA: A Lattice-Based Simulation
of Biased-Nonce Key Recovery and a Signature-Auditing Defence."*

**Course context:** College CNS (Cryptography & Network Security) internal
project worth 20 marks. Deliverable = working demo + technical paper. This is a
*demonstration* of a real-world attack/defence, not a production product.

**The idea in one line:** ECDSA signing uses a secret random number (the
"nonce", k) once per signature. If k is even slightly predictable (a few top
bits always zero, or reused), an attacker who sees only the *public* signatures
can recover the *private* key by modelling it as the Hidden Number Problem and
solving it with lattice reduction (LLL). The fix is RFC 6979 deterministic
nonces. Real cases: Sony PS3 (2010), Android Bitcoin wallets (2013), TPM-FAIL &
Minerva (2019), PuTTY CVE-2024-31497 (2024).

**Why this topic:** unique in the class (nobody else does signatures/lattices),
rests on peer-reviewed work (Breitner & Heninger 2019; Nguyen–Shparlinski),
has attack + defence + measurable results, and runs on a normal laptop.

---

## 2. Key technical decisions (do not re-litigate)

- **Zero third-party dependencies.** Everything uses the Python standard library
  only. No pip install, no fpylll, no SageMath. Reason: bullet-proof for a live
  demo on Windows; eliminates environment/setup bugs.
- **No GPU / no Kaggle.** Lattice attacks are CPU-only. (GPU was for a different
  candidate topic that we did NOT choose.)
- **Python:** target the standard Windows Python (`py`, 3.13). Code is 3.8+ safe.
- **LLL:** exact **integer** LLL (Cohen, Alg. 2.6.3), delta = 3/4. Chosen after
  float Gram-Schmidt failed (catastrophic cancellation at 256-bit entries) and
  exact-rational LLL was too slow. Integer LLL is exact AND fast enough.
- **Lattice:** compact "eliminate-d" Kannan embedding (entries ~2^256, dim m+1),
  ~4x faster than the naive n^2-scaled construction.
- **Reliability rule of thumb:** need about `m >= 1.6 * bits / leak` signatures
  for 100% recovery with delta=3/4. Verified by a 5-trial sweep (all 5/5).
- **Demo default:** secp256k1, leak = 32 bits, m = 14 signatures -> ~1.5 s.
- **Frontend decision:** build BOTH a web UI (primary, impressive for professor)
  and a terminal demo (fallback that needs nothing). Same real crypto under both.
- **Bias direction (added Task 7):** the leaky signer supports MSB bias (top
  bits zero, the PuTTY shape) and LSB bias (bottom bits zero, from truncating
  RNG wrappers). The LSB case is folded into the same lattice by multiplying the
  HNP coefficients by the inverse of 2^leak, so there is one attack, not two.
- **Forgery (added Task 7):** once the key is recovered, `forge_signature`
  signs an attacker-chosen message (RFC 6979 nonce) that verifies under the
  victim's public key. This is the real-world impact and is shown in both UIs.
- **Attack retries:** `attack` retries with a rotated pivot and delta 99/100 if
  the cheap delta 3/4 pass misses; the first pass still returns immediately when
  it works, so the common case is unchanged.
- **Audit leak-probing:** probes an ascending ladder (step 8) from the smallest
  feasible leak and stops at the first hit. Under-assuming the leak still
  recovers, so the ladder need not hit the exact value. This fixed a real bug
  where an off-grid leak (e.g. 40 bits / 10 sigs) was wrongly reported SAFE.

### Measured timing (secp256k1, delta=3/4, 100% success)
| leaked bits | signatures | lattice dim | time |
|---|---|---|---|
| 64 | 6  | 7  | 0.05 s |
| 48 | 8  | 9  | 0.14 s |
| 32 | 12–14 | 13–15 | 0.8–1.6 s |
| 24 | 18 | 19 | ~4 s |
| 20 | 22 | 23 | ~10 s |
| 16 | 28 | 29 | ~27 s |

---

## 3. Files

| File | Purpose | Status |
|---|---|---|
| `noncelib.py` | Core: EC math, ECDSA, RFC6979, integer LLL, attack, forgery, audit | DONE, tested |
| `test_noncelib.py` | 43 correctness tests (stdlib, no pytest) | DONE, 43/43 pass |
| `debug_attack.py` | Dev script: timing of attack across params | dev only |
| `reliability.py` | Dev script: multi-trial success-rate sweep | dev only |
| `demo_terminal.py` | Terminal story demo (fallback for the viva) | DONE, runs |
| `app.py` | stdlib http.server backend + JSON API | DONE, all endpoints verified |
| `templates/index.html` + `static/` | Web UI | DONE, IDs verified |
| `results/benchmark.json` | Precomputed phase-transition data for the chart | DONE |
| `README.md` | How to run | DONE |
| `run_web.bat`, `run_terminal.bat` | One-click launchers | DONE |
| `paper/nonceleak.tex` | IEEE LaTeX paper (Overleaf-ready, pgfplots chart) | DONE |
| `paper/nonceleak.docx` | Word version of the paper | DONE, validated |
| `paper/build/` | docx-js build tool (needs `npm install docx` to regen) | dev only |
| `presentation/NonceLeak_Presentation.pptx` | 12-slide deck for the viva, with speaker notes | DONE, validated |

---

## 4. Progress log (newest first)

- **Task 9 — publish to GitHub:** Published the project at
  https://github.com/prajyotkotekar/NonceLeak (public). Initialised a git repo
  scoped to `nonceleak/` with a local (not global) identity using the GitHub
  no-reply email, so the real email never enters the public history. Added
  `.gitignore` (Python/Node build artifacts, OS/editor cruft, secrets patterns,
  and Claude Code tooling: `.claude/`, `.agents/`, `skills-lock.json`) and an
  MIT `LICENSE`. History is ~41 real, incremental commits built from this
  project's actual development, not one bulk import: most changed files got a
  true "before" and "after" commit (original content versus the current file),
  and files touched in several passes (`noncelib.py`, `test_noncelib.py`,
  `app.py`, `demo_terminal.py`, this file, the README) got one commit per real
  edit. No commit credits an AI assistant or adds a co-author trailer, per the
  user's explicit instruction; they will add that attribution themselves once
  the project is finished.

- **Task 8 — presentation:** Built a 12-slide PowerPoint for the professor:
  `presentation/NonceLeak_Presentation.pptx` (16:9, theme + layouts + sections,
  speaker notes on every slide, validated, visually checked slide by slide via
  PowerPoint export). Flow: title, project overview, ECDSA signing, problem
  statement (biased nonce bit-strip figure), real incidents timeline, HNP/LLL
  attack, workflow (attack path + defence path), architecture/functions, live-demo
  screenshots (real captures of the web UI), results chart + stat tiles (from
  `results/benchmark.json`), defence (NonceAudit + RFC 6979 + advantages), use
  cases / where / why / thank-you. User asked for the technical terms on the
  slides (ECDSA, nonce k, HNP, Kannan embedding, LLL, RFC 6979 HMAC-DRBG), so the
  slides use them; the plain-language explanation lives in the speaker notes.
  Title slide has no author names; add them before presenting. The build script
  lived in the scratchpad (needs npm react-icons/sharp), so to change the deck
  edit the .pptx directly or rebuild from scratch.

- **Task 7 — review, bug-fix, features, frontend redesign:** Swept the whole
  project. Fixed real bugs: `inv_mod(0)` now raises instead of returning a wrong
  value; point doubling handles the order-2 (y=0) case; the ECDSA hash
  truncation is driven by the digest length, not the value's bit length, so two
  messages can never be truncated inconsistently; nonce-reuse recovery now
  survives low-s (BIP-62) normalisation and verifies against the public key; and
  the audit's leak-probing bug (off-grid leaks wrongly reported SAFE) is fixed.
  New features: LSB nonce bias alongside MSB (one folded lattice), signature
  forgery with the recovered key, `estimate_signatures` helper, and attack
  retries (rotated pivot + delta 99/100). Web backend gained a `bias` option on
  generate and a `/api/forge` endpoint. Tests grew 28 -> 43, all pass (~30 s).
  Redesigned the web UI (index.html + style.css + app.js) into a restrained
  security-tool look: paper/ink light theme and slate dark theme, one signal
  colour per state, no emoji or gradients, sentence-case headings, humanised
  copy, plus the bias selector and a forgery panel. All API endpoints
  re-verified in-process; static assets serve 200. The paper (both formats) was
  left untouched so .tex and .docx stay in sync; see "next steps" to extend it.

- **Task 6 — paper:** Wrote the technical paper in BOTH formats the user asked
  for: `paper/nonceleak.tex` (IEEEtran, with an embedded pgfplots phase-transition
  figure, compiles on Overleaf with no extra files) and `paper/nonceleak.docx`
  (generated via docx-js, validated: zip OK, all sections + Table I + references
  present). Content is grounded in our real measured results.
- **Task 5 — web app:** Built `app.py` (stdlib http.server, threaded) + web UI
  (`templates/index.html`, `static/style.css`, `static/app.js`). Verified every
  endpoint with curl: generate/attack/audit/fix/reuse/benchmark, on both curves.
  Attack succeeds + matches key; fix -> attack fails + SAFE; reuse -> CRITICAL.
  JS element IDs checked against HTML. README + .bat launchers added.
- **Task 4 — terminal demo + benchmark:** `demo_terminal.py` runs all 6 steps
  end to end; `gen_benchmark.py` wrote `results/benchmark.json` (6 points, all
  recover).
- **Task 3 — core library:** Implemented and fully tested `noncelib.py`
  (EC arithmetic for secp256k1 & P-256, ECDSA sign/verify with injectable
  nonce, biased + RFC6979 nonce generators, integer LLL, HNP lattice attack,
  NonceAudit with reuse/vulnerable/safe verdicts). Fixed two issues found by
  testing: float LLL -> exact integer LLL; naive lattice -> compact lattice.
  **28/28 tests pass in 17 s.** Core is correct and demo-ready.
- **Task 2 — skills:** installed explanation + build skills (see section 5).
- **Task 1 — topic research:** surveyed 9 friend topics, proposed 4 unique
  ideas, user chose NonceLeak (Topic 1).

### Status: COMPLETE
All deliverables done and verified: core library (28/28 tests), terminal demo,
web app (all endpoints), benchmark data, README, launchers, IEEE LaTeX paper,
Word paper. Eng. `eli5` was used to explain the four candidate topics; `docx`
skill used to build the Word paper.

### Possible next steps if asked
- Extend the paper (both .tex and .docx together) to describe the LSB bias
  reduction and the forgery step now in the code, so all deliverables match.
  Regenerating the .docx needs `npm install docx` under `paper/build/`.
- Add a figure image to the .docx (needs matplotlib or LibreOffice, not present).
- Extend attack to single-bit leakage (needs BKZ/sieving, out of current scope).
- Add P-521 curve to match the exact PuTTY CVE.
- Fill in author name / institution placeholders in both papers before submission.

---

## 5. Skills installed and what each is for

Installed under `../.agents/skills/` (symlinked to Claude Code).

| Skill | Applied to which task |
|---|---|
| `find-skills` | Discovering/installing any further skills we need |
| `eli5` | Explaining crypto concepts to the user in simple terms |
| `cryptography` | Reference for lattice attacks / HNP / signature forgery (notes only, read before trusting) |
| `academic-paper` | Structuring & writing the technical paper (full pipeline, IEEE) |
| `scientific-writing` | Methodology / results / discussion sections with evidence provenance |
| `literature-review` | Related-work section; finding & citing prior papers |
| `latex-paper-en` | Typesetting the paper in LaTeX / IEEE, citations, tables, pseudocode |
| `stride-threat-modeling` | The threat-model section (attacker capabilities, abuse paths) |
| `security-threat-model` | Repo-grounded threat enumeration for the defence/audit part |
| `diagnosing-bugs` | Debugging any failing code during the build |
| `python-testing-patterns` | Designing the test suite / verification strategy |

**Rule:** before writing the paper, invoke `academic-paper` / `latex-paper-en`;
before the threat-model section, invoke the STRIDE skill; when stuck on a bug,
invoke `diagnosing-bugs`.

---

## 6. How to run (will be finalised with README)
- Tests: `py test_noncelib.py`
- Terminal demo: `py demo_terminal.py`
- Web demo: `py app.py` then open the printed `http://localhost:PORT`
