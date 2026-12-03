// Generate the Word version of the NonceLeak paper.
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  LevelFormat, PageBreakBefore,
} = require("docx");

const ACCENT = "1F3A5F";
const GRAY = "555555";

function p(text, opts = {}) {
  const runs = Array.isArray(text) ? text
    : [new TextRun({ text, bold: opts.bold, italics: opts.italics,
                     size: opts.size, color: opts.color })];
  return new Paragraph({
    children: runs,
    alignment: opts.align,
    spacing: { after: opts.after == null ? 120 : opts.after,
               before: opts.before || 0, line: 276 },
    heading: opts.heading,
    pageBreakBefore: opts.pageBreakBefore,
    bullet: opts.bullet ? { level: 0 } : undefined,
  });
}

function h1(text) { return p(text, { heading: HeadingLevel.HEADING_1 }); }
function h2(text) { return p(text, { heading: HeadingLevel.HEADING_2 }); }

const children = [];

// ---- Title block ----
children.push(new Paragraph({
  alignment: AlignmentType.CENTER,
  spacing: { after: 80 },
  children: [new TextRun({
    text: "How Few Leaked Bits Break ECDSA: A Lattice-Based Simulation of "
        + "Biased-Nonce Key Recovery and a Signature-Auditing Defence",
    bold: true, size: 32, color: ACCENT })],
}));
children.push(new Paragraph({
  alignment: AlignmentType.CENTER, spacing: { after: 40 },
  children: [new TextRun({ text: "[Author Name]", size: 24 })] }));
children.push(new Paragraph({
  alignment: AlignmentType.CENTER, spacing: { after: 240 },
  children: [new TextRun({
    text: "Department of Computer Science and Engineering, [Institution], "
        + "[City, Country] — [student email]",
    size: 18, color: GRAY, italics: true })] }));

// ---- Abstract ----
children.push(p([new TextRun({ text: "Abstract — ", bold: true, italics: true }),
  new TextRun({ italics: true, text:
  "The security of the Elliptic Curve Digital Signature Algorithm (ECDSA) rests "
  + "on a per-signature secret called the nonce. The nonce must be uniform and "
  + "secret; if it is reused, or if only a few of its leading bits are "
  + "predictable, the private key leaks. We build an end-to-end simulation of "
  + "this failure. A signer is configured to emit nonces whose top L bits are "
  + "zero, and an attacker who observes only the public key and a batch of valid "
  + "signatures recovers the private key by casting the problem as the Hidden "
  + "Number Problem and solving it with lattice reduction. Our implementation is "
  + "self-contained and uses an exact integer LLL routine, so recovery is "
  + "numerically exact even for 256-bit moduli. On secp256k1 we recover the key "
  + "with success rate 5/5 across the tested configurations, needing roughly "
  + "1.6*ceil(log2(n)/L) signatures; for example 13 signatures at L=32 in under "
  + "one second on a laptop CPU. We then present NonceAudit, a defensive tool "
  + "that inspects a batch of signatures and reports whether they expose the "
  + "key, detecting both catastrophic nonce reuse and exploitable bias. Finally "
  + "we validate the standard mitigation: re-signing with RFC 6979 deterministic "
  + "nonces removes the structure, and the identical attack fails. The work "
  + "reproduces, in simulation, the mechanism behind real incidents including "
  + "the Sony PlayStation 3 key compromise and PuTTY CVE-2024-31497." })]));
children.push(p([new TextRun({ text: "Keywords — ", bold: true, italics: true }),
  new TextRun({ italics: true, text:
  "ECDSA, nonce bias, Hidden Number Problem, lattice reduction, LLL, RFC 6979, "
  + "cryptanalysis, key recovery." })], { after: 200 }));

// ---- I. Introduction ----
children.push(h1("I. Introduction"));
children.push(p(
  "Digital signatures authenticate software updates, TLS handshakes, SSH logins "
  + "and cryptocurrency transactions. ECDSA is among the most widely deployed "
  + "signature schemes. Its one weak point is operational rather than "
  + "mathematical: every signature consumes a fresh random value k, the nonce, "
  + "and the scheme is secure only while k is both uniform and secret. This "
  + "requirement has been violated repeatedly in practice. The Sony PlayStation "
  + "3 used a constant nonce and lost its master signing key in 2010. A 2013 "
  + "Android SecureRandom flaw let attackers drain Bitcoin wallets. The TPM-FAIL "
  + "and Minerva disclosures of 2019 recovered keys from hardware security "
  + "modules and smart cards through timing leakage of a few nonce bits. Most "
  + "recently, PuTTY's biased P-521 nonces (CVE-2024-31497, 2024) allowed SSH "
  + "key recovery from roughly sixty signatures."));
children.push(p(
  "These incidents share one root cause: partial predictability of the nonce. "
  + "The purpose of this work is to make that cause concrete and measurable. We "
  + "implement the full pipeline — a deliberately biased signer, the lattice "
  + "attack that breaks it, a defensive auditor, and the deterministic-nonce fix "
  + "— and we quantify exactly how much leakage, over how many signatures, is "
  + "fatal."));
children.push(p("Contributions.", { bold: true, after: 60 }));
[
  "A self-contained, dependency-free implementation of ECDSA over secp256k1 and "
  + "NIST P-256 with an injectable nonce, enabling controlled bias experiments.",
  "A compact “eliminate-d” Hidden Number Problem lattice solved with an "
  + "exact integer LLL, giving bug-free recovery at full 256-bit size on a "
  + "commodity CPU.",
  "An empirical phase-transition study relating leaked bits, signature count, "
  + "lattice dimension and running time, with a measured recovery rule of thumb.",
  "NonceAudit, a defensive tool that classifies a batch of signatures as SAFE, "
  + "VULNERABLE, or CRITICAL, and an experimental confirmation that RFC 6979 "
  + "deterministic nonces defeat the attack.",
].forEach(t => children.push(p(t, { bullet: true, after: 60 })));

// ---- II. Background ----
children.push(h1("II. Background"));
children.push(h2("A. ECDSA"));
children.push(p(
  "Fix an elliptic curve with base point G of prime order n. A private key is an "
  + "integer d in [1, n-1] and the public key is Q = dG. To sign a message with "
  + "hash h (reduced to log2(n) bits), the signer picks a nonce k in [1, n-1], "
  + "computes r = (kG).x mod n and s = k^-1 (h + r d) mod n, and outputs (r, s). "
  + "Verification recomputes R = (h s^-1) G + (r s^-1) Q and checks R.x = r."));
children.push(h2("B. Why a biased nonce is fatal"));
children.push(p(
  "Rearranging the signing equation gives k = s^-1 h + s^-1 r d (mod n), so for "
  + "each signature i: k_i = u_i + t_i d (mod n), where u_i = s_i^-1 h_i and "
  + "t_i = s_i^-1 r_i. The attacker knows u_i and t_i (functions of public "
  + "values) but not d or k_i. One such equation is useless because both are "
  + "unknown. However, if the top L bits of every k_i are zero, then "
  + "0 <= k_i < K with K = 2^(log2(n) - L). Each signature now constrains d to a "
  + "narrow band, and enough of them pin it down."));
children.push(h2("C. The Hidden Number Problem"));
children.push(p(
  "The relation k_i = u_i + t_i d (mod n) with small k_i is exactly the Hidden "
  + "Number Problem (HNP) of Boneh and Venkatesan: recover a hidden d from many "
  + "linear samples whose error (here k_i) is small. Nguyen and Shparlinski "
  + "showed the HNP reduces to a short-vector problem in a lattice, which LLL "
  + "solves efficiently when enough samples are available."));

// ---- III. Threat Model ----
children.push(h1("III. Threat Model"));
children.push(p([new TextRun({ text: "Assets. ", bold: true }),
  new TextRun("The signer's long-term private key d.")]));
children.push(p([new TextRun({ text: "Attacker capability. ", bold: true }),
  new TextRun("A passive observer. The attacker reads the public key Q and a set "
  + "of valid signatures (r_i, s_i) on known messages. The attacker never sees "
  + "the nonces, the private key, or any side channel; the only weakness "
  + "exploited is the statistical bias already present in the published "
  + "signatures.")]));
children.push(p([new TextRun({ text: "Trust boundary. ", bold: true }),
  new TextRun("The boundary is the signer's random number generator. Everything "
  + "the signer publishes is public; everything inside (key, nonces, RNG state) "
  + "is secret. The vulnerability is a failure of the RNG to keep the nonce "
  + "uniform, which turns public data into a key-recovery oracle.")]));
children.push(p([new TextRun({ text: "Out of scope. ", bold: true }),
  new TextRun("We do not attack the discrete logarithm directly, nor the hash "
  + "function; a correctly implemented signer with uniform nonces is not "
  + "threatened by this work.")]));

// ---- IV. Methodology ----
children.push(h1("IV. Methodology"));
children.push(h2("A. Eliminating the key to shrink the lattice"));
children.push(p(
  "A direct HNP lattice carries d as an extra, differently scaled coordinate, "
  + "which inflates entries. We instead eliminate d against the first signature. "
  + "Since d = (k_0 - u_0) t_0^-1, for i >= 1 we get k_i = c_i + A_i k_0 (mod n), "
  + "where A_i = t_i t_0^-1 and c_i = u_i - A_i u_0. Now every unknown "
  + "k_0..k_(m-1) is small (< K), so lattice entries stay of size ~n rather than "
  + "n^2."));
children.push(h2("B. Lattice construction"));
children.push(p(
  "We use a Kannan embedding of dimension m+1 with integer basis rows: "
  + "b_0 = (1, A_1, ..., A_(m-1), 0); b_i = (0, ..., n at column i, ..., 0) for "
  + "1 <= i < m; and b_m = (0, c_1, ..., c_(m-1), K). The vector "
  + "(-k_0, -k_1, ..., -k_(m-1), K) lies in this lattice and has norm about "
  + "sqrt(m+1)*K, far shorter than a generic lattice vector when m*L exceeds "
  + "log2(n). LLL therefore surfaces it."));
children.push(h2("C. Exact integer LLL"));
children.push(p(
  "Floating-point Gram-Schmidt fails for 256-bit entries: catastrophic "
  + "cancellation makes the reduction coefficients meaningless, and the "
  + "“reduced” basis is not short. We instead use the exact integer LLL "
  + "of Cohen (Algorithm 2.6.3), which tracks the integer sub-determinants d_k "
  + "and the integers lambda(i,j) = d_j * mu(i,j). All arithmetic is exact, so "
  + "there is no rounding error and no rational-denominator blow-up, and recovery "
  + "is reliable at full cryptographic size. We use the Lovasz parameter "
  + "delta = 3/4."));
children.push(h2("D. Key extraction"));
children.push(p(
  "For each reduced vector carrying the embedding marker +/-K in its last "
  + "coordinate, we read each leading coordinate as a candidate nonce k_i, "
  + "recover d = (k_i - u_i) t_i^-1 mod n, and accept it only if dG = Q. The "
  + "public key is thus used purely as an exact correctness oracle."));
children.push(h2("E. NonceAudit: the defence"));
children.push(p(
  "NonceAudit inspects a batch of signatures without any secret. It first checks "
  + "for repeated r values; a collision means a reused nonce and the key is "
  + "recovered algebraically from two signatures. Otherwise it mounts the lattice "
  + "attack for the leakage levels the available signature count can support. A "
  + "success is reported as VULNERABLE; reuse as CRITICAL; and a batch that "
  + "resists both as SAFE."));

// ---- V. Implementation ----
children.push(h1("V. Implementation"));
children.push(p(
  "The system is written in Python using only the standard library — no external "
  + "cryptography, lattice, or numerical packages — so it runs on any Python 3.8+ "
  + "installation without setup. It implements curve arithmetic for secp256k1 and "
  + "NIST P-256, ECDSA signing with a caller-supplied nonce, verification, the "
  + "biased and RFC 6979 nonce generators, the integer LLL, the attack, and "
  + "NonceAudit. A browser front end and a terminal front end drive the same "
  + "core. A suite of 28 tests checks curve laws, sign/verify round-trips, "
  + "RFC 6979 determinism, LLL reduction, the attack on both curves, reuse "
  + "recovery, and the three audit verdicts."));

// ---- VI. Experimental Evaluation ----
children.push(h1("VI. Experimental Evaluation"));
children.push(h2("A. Setup"));
children.push(p(
  "All experiments use secp256k1 (log2(n) = 256) on a commodity laptop CPU, with "
  + "delta = 3/4. For each configuration we generate a fresh random key, sign "
  + "with the configured bias, and run the attack, verifying the recovered key "
  + "against the public key."));
children.push(h2("B. Cost versus leakage"));
children.push(p(
  "Table I reports the measured cost. Fewer leaked bits demand more signatures "
  + "and a larger lattice, and running time grows with lattice dimension. Across "
  + "five independent trials per setting the attack succeeded every time for all "
  + "configurations shown."));

// Table I
function cell(text, w, opts = {}) {
  return new TableCell({
    width: { size: w, type: WidthType.DXA },
    shading: opts.head ? { type: ShadingType.CLEAR, fill: ACCENT } : undefined,
    margins: { top: 40, bottom: 40, left: 80, right: 80 },
    children: [new Paragraph({
      alignment: opts.align || AlignmentType.CENTER,
      spacing: { after: 0, line: 240 },
      children: [new TextRun({ text, bold: opts.head, size: 18,
        color: opts.head ? "FFFFFF" : "000000" })] })],
  });
}
const COLS = [1400, 1300, 1300, 1200, 1200];
const TW = COLS.reduce((a, b) => a + b, 0);
function row(cells, head) {
  return new TableRow({
    tableHeader: !!head,
    children: cells.map((c, i) => cell(c, COLS[i], { head })) });
}
const tableI = new Table({
  width: { size: TW, type: WidthType.DXA },
  columnWidths: COLS,
  rows: [
    row(["leaked bits L", "signatures m", "lattice dim", "time (s)", "recovered"], true),
    row(["64", "6", "7", "0.05", "yes"]),
    row(["48", "8", "9", "0.11", "yes"]),
    row(["40", "9", "10", "0.19", "yes"]),
    row(["32", "13", "14", "0.92", "yes"]),
    row(["28", "15", "16", "1.95", "yes"]),
    row(["24", "18", "19", "4.54", "yes"]),
  ],
});
children.push(new Paragraph({
  alignment: AlignmentType.CENTER, spacing: { before: 80, after: 60 },
  children: [new TextRun({ text: "TABLE I.  Measured key-recovery cost on "
    + "secp256k1 (exact integer LLL).", bold: true, size: 16, color: GRAY })] }));
children.push(tableI);
children.push(p(
  "A practical rule emerges: reliable recovery needs about "
  + "m = 1.6 * ceil(log2(n)/L) signatures, i.e. modestly above the "
  + "information-theoretic floor ceil(log2(n)/L) at which the total leaked "
  + "information first exceeds the key size. Figure 1 in the accompanying LaTeX "
  + "version plots the measured requirement against this floor.", { before: 120 }));
children.push(h2("C. Nonce reuse"));
children.push(p(
  "When two signatures reuse the same nonce (identical r), the key is recovered "
  + "in closed form from just those two signatures, with no lattice required. "
  + "This is the Sony PlayStation 3 failure mode, and NonceAudit flags it as "
  + "CRITICAL."));
children.push(h2("D. Defence validation"));
children.push(p(
  "Re-signing the same messages with RFC 6979 deterministic nonces and repeating "
  + "the attack with identical parameters yields no recovery: the reduced lattice "
  + "contains no short vector encoding the key, because the nonces are full-size "
  + "and unbiased. NonceAudit reports SAFE. This confirms the mitigation "
  + "operationally rather than only in principle."));

// ---- VII. Related Work ----
children.push(h1("VII. Related Work"));
children.push(p(
  "Boneh and Venkatesan introduced the Hidden Number Problem; Nguyen and "
  + "Shparlinski reduced biased-nonce ECDSA to it via lattices. Breitner and "
  + "Heninger applied lattice HNP solving to recover keys from biased nonces in "
  + "deployed cryptocurrency and TLS systems. TPM-FAIL and Minerva obtained the "
  + "required bias through timing side channels on hardware. Albrecht and "
  + "Heninger strengthened the reduction with a bounded-distance-decoding-with-"
  + "predicate approach that pushes recovery to single-bit leakage. Our "
  + "contribution is not a new attack but a compact, dependency-free, "
  + "numerically exact reproduction with a defensive auditor and a controlled "
  + "measurement of the leakage/signature trade-off, built for teaching and for "
  + "pre-deployment checking."));

// ---- VIII. Limitations ----
children.push(h1("VIII. Limitations and Future Work"));
children.push(p(
  "Our LLL with delta = 3/4 reliably handles leakage down to about L = 16 bits "
  + "at 256-bit size within interactive time; pushing to single-bit leakage as in "
  + "the strongest literature requires BKZ or sieving and a predicate, which we "
  + "leave to future work. We model bias as fixed zero leading bits; real leaks "
  + "may expose low bits, scattered bits, or a biased distribution, each of which "
  + "maps to a slightly different lattice. Finally, NonceAudit certifies "
  + "vulnerability by succeeding; a SAFE verdict means “no exploitable bias "
  + "found at the tested levels,” not a proof of uniform randomness."));

// ---- IX. Conclusion ----
children.push(h1("IX. Conclusion"));
children.push(p(
  "A nonce that leaks even a handful of bits turns a batch of ordinary, valid "
  + "ECDSA signatures into a complete disclosure of the private key. We "
  + "demonstrated this end to end with an exact, dependency-free lattice attack, "
  + "measured precisely how leakage trades off against the number of signatures, "
  + "and showed that the standard RFC 6979 deterministic-nonce construction "
  + "removes the weakness. The practical lesson for implementers is unambiguous: "
  + "never rely on a general-purpose RNG for ECDSA nonces; derive them "
  + "deterministically from the key and message."));

// ---- References ----
children.push(h1("References"));
const refs = [
  "D. Boneh and R. Venkatesan, “Hardness of computing the most significant "
  + "bits of secret keys in Diffie-Hellman and related schemes,” CRYPTO, 1996.",
  "P. Q. Nguyen and I. E. Shparlinski, “The insecurity of the elliptic curve "
  + "digital signature algorithm with partially known nonces,” Designs, Codes "
  + "and Cryptography, 2003.",
  "J. Breitner and N. Heninger, “Biased nonce sense: Lattice attacks against "
  + "weak ECDSA signatures in cryptocurrencies,” Financial Cryptography, 2019.",
  "D. Moghimi, B. Sunar, T. Eisenbarth, and N. Heninger, “TPM-FAIL: TPM meets "
  + "timing and lattice attacks,” USENIX Security, 2020.",
  "J. Jancar et al., “Minerva: The curse of ECDSA nonces,” CHES, 2020.",
  "M. R. Albrecht and N. Heninger, “On bounded distance decoding with "
  + "predicate: Breaking the lattice barrier for the hidden number problem,” "
  + "EUROCRYPT, 2021.",
  "A. K. Lenstra, H. W. Lenstra, and L. Lovasz, “Factoring polynomials with "
  + "rational coefficients,” Mathematische Annalen, 1982.",
  "H. Cohen, A Course in Computational Algebraic Number Theory. Springer, 1993, "
  + "Algorithm 2.6.3.",
  "T. Pornin, “Deterministic usage of DSA and ECDSA (RFC 6979),” IETF, 2013.",
  "“CVE-2024-31497: PuTTY biased ECDSA nonce key recovery,” 2024.",
];
refs.forEach((r, i) => children.push(p(`[${i + 1}] ${r}`, { after: 60, size: 18 })));

const doc = new Document({
  creator: "NonceLeak",
  title: "NonceLeak paper",
  styles: {
    default: {
      document: { run: { font: "Calibri", size: 22 } },
      heading1: { run: { font: "Calibri", size: 26, bold: true, color: ACCENT },
        paragraph: { spacing: { before: 240, after: 100 }, keepNext: true } },
      heading2: { run: { font: "Calibri", size: 23, bold: true, color: "333333" },
        paragraph: { spacing: { before: 140, after: 60 }, keepNext: true } },
    },
  },
  numbering: {
    config: [{
      reference: "b",
      levels: [{ level: 0, format: LevelFormat.BULLET, text: "•",
        alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 420, hanging: 240 } } } }],
    }],
  },
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 },
      margin: { top: 1080, bottom: 1080, left: 1080, right: 1080 } } },
    children,
  }],
});

Packer.toBuffer(doc).then(buf => {
  const out = path.join(__dirname, "..", "nonceleak.docx");
  fs.writeFileSync(out, buf);
  console.log("wrote", out, buf.length, "bytes");
});
