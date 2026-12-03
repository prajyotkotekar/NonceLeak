"use strict";

const $ = (id) => document.getElementById(id);

async function api(path, body) {
  const res = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

function setBusy(btn, busy, label) {
  btn.disabled = busy;
  if (busy) {
    btn.dataset.label = btn.innerHTML;
    btn.innerHTML = '<span class="spinner"></span>' + (label || "Working…");
  } else if (btn.dataset.label) {
    btn.innerHTML = btn.dataset.label;
  }
}

function rail(step) {
  ["r1", "r2", "r3"].forEach((id, i) => {
    $(id).classList.toggle("active", i <= step);
  });
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

function clip(hex, n = 22) {
  return hex.length > n ? hex.slice(0, n) + "…" : hex;
}

// ---- bias segmented control ----------------------------------------------
let bias = "msb";
document.querySelectorAll("#bias button").forEach((b) => {
  b.addEventListener("click", () => {
    bias = b.dataset.bias;
    document.querySelectorAll("#bias button").forEach((o) =>
      o.setAttribute("aria-pressed", String(o === b)));
  });
});

// ---- sliders / estimates --------------------------------------------------
const leak = $("leak"), sigs = $("sigs");
function suggest() {
  const L = parseInt(leak.value, 10);
  const rec = Math.max(3, Math.ceil((1.6 * 256) / L));
  $("leakVal").textContent = leak.value;
  $("sigsVal").textContent = sigs.value;
  $("recSigs").textContent = rec;
  const dim = parseInt(sigs.value, 10) + 1;
  let t = "under 1 s";
  if (dim > 22) t = "about 25 s";
  else if (dim > 18) t = "5 to 10 s";
  else if (dim > 14) t = "1 to 2 s";
  $("timeHint").textContent = t;
}
leak.addEventListener("input", suggest);
sigs.addEventListener("input", suggest);
suggest();

// ---- scenario rendering ---------------------------------------------------
let scenarioReady = false;

function sigRows(list) {
  return (list || []).map((s) =>
    `<tr><td>${s.i}</td><td>${esc(s.msg)}</td>` +
    `<td class="mono">${clip(s.r)}</td><td class="mono">${clip(s.s)}</td></tr>`
  ).join("");
}

function metaLine(d) {
  if (d.mode === "biased") {
    const where = d.bias === "lsb" ? "bottom" : "top";
    return `${d.curve} · ${d.num} signatures · ${where} ${d.leak} nonce bits leaked`;
  }
  if (d.mode === "safe") return `${d.curve} · ${d.num} signatures · RFC 6979 (fixed)`;
  if (d.mode === "reuse") return `${d.curve} · one nonce signed twice`;
  return `${d.curve} · ${d.num} signatures`;
}

function renderScenario(d) {
  $("scenario").classList.remove("hidden");
  $("actionsCard").classList.remove("hidden");
  $("pubx").textContent = d.pub_x;
  $("privVal").textContent = d.priv_masked + "  (hidden from the attacker)";
  $("privVal").className = "mono secret";
  $("scMeta").textContent = metaLine(d);
  $("sigBody").innerHTML = sigRows(d.signatures);
  $("sigCount").textContent = d.num;
  scenarioReady = true;
  $("attackResult").classList.add("hidden");
  $("auditResult").classList.add("hidden");
  $("forgePanel").classList.add("hidden");
  $("forgeResult").classList.add("hidden");
}

$("btnGen").addEventListener("click", async () => {
  const btn = $("btnGen");
  setBusy(btn, true, "Generating…");
  try {
    const d = await api("/api/generate", {
      curve: $("curve").value,
      leak: parseInt(leak.value, 10),
      sigs: parseInt(sigs.value, 10),
      bias,
    });
    if (!d.ok) { alert(d.error || "error"); return; }
    renderScenario(d);
    rail(0);
  } finally { setBusy(btn, false); }
});

$("btnReuse").addEventListener("click", async () => {
  const btn = $("btnReuse");
  setBusy(btn, true, "Signing…");
  try {
    const d = await api("/api/reuse", { curve: $("curve").value });
    if (!d.ok) { alert(d.error || "error"); return; }
    d.mode = "reuse"; d.num = 2;
    renderScenario(d);
    rail(0);
  } finally { setBusy(btn, false); }
});

// ---- attack ---------------------------------------------------------------
$("btnAttack").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnAttack");
  setBusy(btn, true, "Reducing lattice…");
  const panel = $("attackResult");
  panel.classList.remove("hidden");
  panel.innerHTML = '<span class="spinner"></span> Building the Hidden Number ' +
    'Problem lattice and reducing it with LLL…';
  try {
    const d = await api("/api/attack", {});
    if (!d.ok) { panel.innerHTML = esc(d.error); return; }
    if (d.success && d.match) {
      $("privVal").textContent = d.recovered;
      $("privVal").className = "mono reveal";
      panel.innerHTML =
        `<div class="headline good"><span class="dot"></span>Private key recovered</div>` +
        `<div class="kv">` +
        `<div class="k">Recovered d</div><div class="mono reveal">${d.recovered}</div>` +
        `<div class="k">Matches victim</div><div class="yes">yes, identical to the real key</div>` +
        `<div class="k">Signatures used</div><div>${d.num}</div>` +
        `<div class="k">Assumed leak</div><div>${d.assumed_leak} bits, ${esc(d.bias).toUpperCase()}</div>` +
        `<div class="k">Lattice dimension</div><div>${d.lattice_dim}</div>` +
        `<div class="k">Time</div><div>${d.seconds} s</div>` +
        `</div>` +
        `<p class="note">The attacker only had the public key and the signatures.
          The bias in the nonces was enough to leak the key.</p>`;
      $("forgePanel").classList.remove("hidden");
      $("forgeResult").classList.add("hidden");
      rail(2);
    } else {
      panel.innerHTML =
        `<div class="headline blocked"><span class="dot"></span>Attack failed, key not recovered</div>` +
        `<p class="note">${esc(d.note)}. With full-size RFC 6979 nonces there is no
          structure for the lattice to catch. Dimension ${d.lattice_dim}, ${d.seconds} s.</p>`;
      $("forgePanel").classList.add("hidden");
    }
  } finally { setBusy(btn, false); }
});

// ---- forgery --------------------------------------------------------------
$("btnForge").addEventListener("click", async () => {
  const btn = $("btnForge");
  const msg = $("forgeMsg").value.trim() || "Pay 1000 coins to the attacker";
  setBusy(btn, true, "Signing…");
  const out = $("forgeResult");
  try {
    const d = await api("/api/forge", { message: msg });
    out.classList.remove("hidden");
    if (!d.ok) { out.innerHTML = esc(d.error); return; }
    out.innerHTML =
      `<div class="kv">` +
      `<div class="k">Forged message</div><div>“${esc(d.message)}”</div>` +
      `<div class="k">r</div><div class="mono">${clip(d.r, 40)}</div>` +
      `<div class="k">s</div><div class="mono">${clip(d.s, 40)}</div>` +
      `<div class="k">Verifies as victim</div>` +
      `<div class="${d.valid ? "yes" : "no"}">${d.valid ? "yes" : "no"}</div>` +
      `</div>`;
  } finally { setBusy(btn, false); }
});

// ---- audit ----------------------------------------------------------------
$("btnAudit").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnAudit");
  setBusy(btn, true, "Auditing…");
  const panel = $("auditResult");
  panel.classList.remove("hidden");
  panel.innerHTML = '<span class="spinner"></span> NonceAudit is probing the signatures…';
  try {
    const d = await api("/api/audit", {});
    if (!d.ok) { panel.innerHTML = esc(d.error); return; }
    const details = (d.details || []).map((x) => `<li>${esc(x)}</li>`).join("");
    let extra = "";
    if (d.recovered) {
      extra = `<div class="kv" style="margin-top:12px">` +
        `<div class="k">Key recovered</div><div class="mono ${d.match ? "reveal" : ""}">${d.recovered}</div>` +
        `<div class="k">Correct</div><div class="${d.match ? "yes" : "no"}">${d.match ? "yes" : "no"}</div></div>`;
    }
    panel.innerHTML =
      `<div class="headline">Verdict <span class="badge ${esc(d.verdict)}">${esc(d.verdict)}</span></div>` +
      extra + `<ul class="details">${details}</ul>`;
    rail(1);
  } finally { setBusy(btn, false); }
});

// ---- fix ------------------------------------------------------------------
$("btnFix").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnFix");
  setBusy(btn, true, "Re-signing…");
  try {
    const d = await api("/api/fix", {});
    if (!d.ok) { alert(d.error || "error"); return; }
    $("scMeta").textContent = `${$("curve").value} · ${d.num} signatures · RFC 6979 (fixed)`;
    $("sigBody").innerHTML = sigRows(d.signatures);
    $("sigCount").textContent = d.num;
    $("privVal").className = "mono secret";
    $("privVal").textContent = $("privVal").textContent.split("  ")[0] + "  (hidden again)";
    $("auditResult").classList.add("hidden");
    $("forgePanel").classList.add("hidden");
    const panel = $("attackResult");
    panel.classList.remove("hidden");
    panel.innerHTML =
      `<div class="headline blocked"><span class="dot"></span>Re-signed with RFC 6979 nonces</div>` +
      `<p class="note">${esc(d.message)} Run the attack again and it will fail:
        deterministic nonces are full-size and unbiased, so nothing leaks.</p>`;
  } finally { setBusy(btn, false); }
});

// ---- phase-transition chart ----------------------------------------------
async function drawChart() {
  const d = await api("/api/benchmark");
  if (!d.ok || !d.rows) { $("chartNote").textContent = d.error || "no data"; return; }
  const rows = d.rows.slice().sort((a, b) => a.leak_bits - b.leak_bits);
  const W = 620, H = 300, m = { l: 52, r: 18, t: 18, b: 48 };
  const xs = rows.map((r) => r.leak_bits);
  const ys = rows.map((r) => r.signatures);
  const theory = rows.map((r) => r.theory_min_sigs);
  const xmin = Math.min(...xs), xmax = Math.max(...xs);
  const ymax = Math.max(...ys, ...theory) * 1.1;
  const px = (v) => m.l + (v - xmin) / (xmax - xmin) * (W - m.l - m.r);
  const py = (v) => H - m.b - v / ymax * (H - m.t - m.b);
  const poly = (acc, color, dash) => {
    const pts = rows.map((r) => `${px(r.leak_bits)},${py(acc(r))}`).join(" ");
    return `<polyline points="${pts}" fill="none" stroke="${color}" ` +
      `stroke-width="2.25" ${dash ? 'stroke-dasharray="5 4"' : ""}/>`;
  };
  const dots = (acc, color) => rows.map((r) =>
    `<circle cx="${px(r.leak_bits)}" cy="${py(acc(r))}" r="3.5" fill="${color}"/>`).join("");
  let grid = "";
  for (const xv of xs) grid += `<text x="${px(xv)}" y="${H - m.b + 18}" text-anchor="middle">${xv}</text>`;
  for (let yv = 0; yv <= ymax; yv += 5) {
    grid += `<line x1="${m.l}" y1="${py(yv)}" x2="${W - m.r}" y2="${py(yv)}" stroke="var(--line-soft)" stroke-width="1"/>`;
    grid += `<text x="${m.l - 8}" y="${py(yv) + 4}" text-anchor="end">${yv}</text>`;
  }
  const svg =
    `<svg viewBox="0 0 ${W} ${H}" width="100%" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Signatures needed versus leaked bits">` +
    grid +
    poly((r) => r.theory_min_sigs, "var(--ink-3)", true) +
    poly((r) => r.signatures, "var(--accent)", false) +
    dots((r) => r.signatures, "var(--accent)") +
    `<text x="${W / 2}" y="${H - 8}" text-anchor="middle">leaked nonce bits per signature</text>` +
    `<text transform="translate(14 ${H / 2}) rotate(-90)" text-anchor="middle">signatures to recover the key</text>` +
    `</svg>`;
  $("chart").innerHTML = svg;
  $("chartLegend").innerHTML =
    `<span><span class="swatch" style="border-color:var(--accent)"></span>measured in this build</span>` +
    `<span><span class="swatch" style="border-color:var(--ink-3);border-top-style:dashed"></span>information-theoretic floor ⌈bits / leak⌉</span>`;
  $("chartNote").textContent = d.note || "";
}
drawChart();
