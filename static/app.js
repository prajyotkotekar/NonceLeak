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
    btn.innerHTML = '<span class="spinner"></span>' + (label || "Working...");
  } else if (btn.dataset.label) {
    btn.innerHTML = btn.dataset.label;
  }
}

function flow(step) {
  ["f1", "f2", "f3"].forEach((id, i) => {
    $(id).classList.toggle("active", i <= step);
  });
}

// ---- controls -------------------------------------------------------------
const leak = $("leak"), sigs = $("sigs");
function suggest() {
  // reliable rule of thumb: m ~ 1.6 * bits / leak
  const rec = Math.ceil((1.6 * 256) / parseInt(leak.value, 10));
  $("leakVal").textContent = leak.value;
  $("sigsVal").textContent = sigs.value;
  $("recSigs").textContent = rec;
  // rough time hint
  const dim = parseInt(sigs.value, 10) + 1;
  let t = "instant";
  if (dim > 22) t = "~25 s"; else if (dim > 18) t = "~5-10 s";
  else if (dim > 14) t = "~1-2 s"; else t = "< 1 s";
  $("timeHint").textContent = t;
}
leak.addEventListener("input", suggest);
sigs.addEventListener("input", suggest);
suggest();

let scenarioReady = false;

function renderScenario(d) {
  $("scenario").classList.remove("hidden");
  $("pubx").textContent = d.pub_x;
  $("privVal").textContent = d.priv_masked + "  (hidden from attacker)";
  $("privVal").className = "mono secret";
  $("scMeta").textContent =
    `${d.curve} · ${d.num} signatures` +
    (d.mode === "biased" ? ` · top ${d.leak} nonce bits leaked`
      : d.mode === "safe" ? " · RFC 6979 (fixed)"
      : d.mode === "reuse" ? " · NONCE REUSED" : "");
  const rows = (d.signatures || []).map(s =>
    `<tr><td>${s.i}</td><td>${s.msg}</td><td class="mono">${s.r.slice(0,22)}…</td>` +
    `<td class="mono">${s.s.slice(0,22)}…</td></tr>`).join("");
  $("sigBody").innerHTML = rows;
  $("sigCount").textContent = d.num;
  scenarioReady = true;
  // reset result panels
  $("attackResult").classList.add("hidden");
  $("auditResult").classList.add("hidden");
}

$("btnGen").addEventListener("click", async () => {
  const btn = $("btnGen");
  setBusy(btn, true, "Generating...");
  try {
    const d = await api("/api/generate", {
      curve: $("curve").value,
      leak: parseInt(leak.value, 10),
      sigs: parseInt(sigs.value, 10),
    });
    if (!d.ok) { alert(d.error || "error"); return; }
    renderScenario(d);
    flow(0);
  } finally { setBusy(btn, false); }
});

$("btnReuse").addEventListener("click", async () => {
  const btn = $("btnReuse");
  setBusy(btn, true, "Signing...");
  try {
    const d = await api("/api/reuse", { curve: $("curve").value });
    if (!d.ok) { alert(d.error || "error"); return; }
    d.leak = null; d.num = 2;
    renderScenario(d);
    flow(0);
  } finally { setBusy(btn, false); }
});

$("btnAttack").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnAttack");
  setBusy(btn, true, "Running LLL lattice reduction...");
  const panel = $("attackResult");
  panel.classList.remove("hidden");
  panel.innerHTML = '<span class="spinner"></span> Building the Hidden Number ' +
    'Problem lattice and reducing it with LLL…';
  try {
    const d = await api("/api/attack", {});
    if (!d.ok) { panel.innerHTML = d.error; return; }
    if (d.success && d.match) {
      $("privVal").textContent = d.recovered;
      $("privVal").className = "mono reveal";
      panel.innerHTML =
        `<div class="big-result ok-text">🔓 Private key RECOVERED from public signatures</div>` +
        `<div class="kv">` +
        `<div class="k">Recovered key</div><div class="mono reveal">${d.recovered}</div>` +
        `<div class="k">Matches victim?</div><div class="ok-text">YES — identical to the real private key</div>` +
        `<div class="k">Signatures used</div><div>${d.num}</div>` +
        `<div class="k">Assumed leaked bits</div><div>${d.assumed_leak}</div>` +
        `<div class="k">Lattice dimension</div><div>${d.lattice_dim}</div>` +
        `<div class="k">Time</div><div>${d.seconds} s</div>` +
        `</div>` +
        `<p class="note">The attacker never saw the private key or the nonces — ` +
        `only the public key and these valid signatures. The bias alone leaked the key.</p>`;
      flow(2);
    } else {
      panel.innerHTML =
        `<div class="big-result fail-text">🔒 Attack FAILED — key not recovered</div>` +
        `<p class="note">${d.note}. With unbiased / RFC 6979 nonces there is no ` +
        `structure for the lattice to exploit. Lattice dim ${d.lattice_dim}, ${d.seconds}s.</p>`;
    }
  } finally { setBusy(btn, false); }
});

$("btnAudit").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnAudit");
  setBusy(btn, true, "Auditing...");
  const panel = $("auditResult");
  panel.classList.remove("hidden");
  panel.innerHTML = '<span class="spinner"></span> NonceAudit is probing the signatures…';
  try {
    const d = await api("/api/audit", {});
    if (!d.ok) { panel.innerHTML = d.error; return; }
    const details = (d.details || []).map(x => `<li>${x}</li>`).join("");
    let extra = "";
    if (d.recovered) {
      extra = `<div class="kv" style="margin-top:10px">` +
        `<div class="k">Key recovered</div><div class="mono ${d.match ? 'reveal' : ''}">${d.recovered}</div>` +
        `<div class="k">Correct?</div><div class="${d.match ? 'ok-text' : 'fail-text'}">${d.match ? 'YES' : 'no'}</div></div>`;
    }
    panel.innerHTML =
      `<div class="big-result">Audit verdict: <span class="badge ${d.verdict}">${d.verdict}</span></div>` +
      extra + `<ul class="details">${details}</ul>`;
    flow(1);
  } finally { setBusy(btn, false); }
});

$("btnFix").addEventListener("click", async () => {
  if (!scenarioReady) { alert("Generate a scenario first."); return; }
  const btn = $("btnFix");
  setBusy(btn, true, "Re-signing with RFC 6979...");
  try {
    const d = await api("/api/fix", {});
    if (!d.ok) { alert(d.error || "error"); return; }
    d.curve = $("curve").value; d.pub_x = $("pubx").textContent;
    d.priv_masked = $("privVal").textContent.split("  ")[0];
    d.mode = "safe";
    // refresh table + meta without wiping the known public key line
    $("scMeta").textContent = `${$("curve").value} · ${d.num} signatures · RFC 6979 (fixed)`;
    const rows = (d.signatures || []).map(s =>
      `<tr><td>${s.i}</td><td>${s.msg}</td><td class="mono">${s.r.slice(0,22)}…</td>` +
      `<td class="mono">${s.s.slice(0,22)}…</td></tr>`).join("");
    $("sigBody").innerHTML = rows;
    $("sigCount").textContent = d.num;
    $("privVal").className = "mono secret";
    $("attackResult").classList.add("hidden");
    $("auditResult").classList.add("hidden");
    const panel = $("attackResult");
    panel.classList.remove("hidden");
    panel.innerHTML = `<div class="big-result ok-text">✅ ${d.message}</div>` +
      `<p class="note">Now press <b>Run lattice attack</b> again — it will FAIL, ` +
      `because deterministic nonces leak nothing.</p>`;
  } finally { setBusy(btn, false); }
});

// ---- phase-transition chart ----------------------------------------------
async function drawChart() {
  const d = await api("/api/benchmark");
  if (!d.ok || !d.rows) { $("chartNote").textContent = d.error || "no data"; return; }
  const rows = d.rows.slice().sort((a, b) => a.leak_bits - b.leak_bits);
  const W = 560, H = 300, m = { l: 54, r: 16, t: 16, b: 46 };
  const xs = rows.map(r => r.leak_bits), ys = rows.map(r => r.signatures);
  const theory = rows.map(r => r.theory_min_sigs);
  const xmin = Math.min(...xs), xmax = Math.max(...xs);
  const ymax = Math.max(...ys, ...theory) * 1.1;
  const px = v => m.l + (v - xmin) / (xmax - xmin) * (W - m.l - m.r);
  const py = v => H - m.b - v / ymax * (H - m.t - m.b);
  const line = (arr, acc, color, dash) => {
    const pts = rows.map((r, i) => `${px(r.leak_bits)},${py(acc(r))}`).join(" ");
    return `<polyline points="${pts}" fill="none" stroke="${color}" ` +
      `stroke-width="2.5" ${dash ? 'stroke-dasharray="5 4"' : ''}/>`;
  };
  const dots = (acc, color) => rows.map(r =>
    `<circle cx="${px(r.leak_bits)}" cy="${py(acc(r))}" r="4" fill="${color}"/>`).join("");
  // axes ticks
  let ticks = "";
  for (const xv of xs) ticks += `<text x="${px(xv)}" y="${H - m.b + 18}" text-anchor="middle">${xv}</text>`;
  for (let yv = 0; yv <= ymax; yv += 5) {
    ticks += `<line x1="${m.l}" y1="${py(yv)}" x2="${W - m.r}" y2="${py(yv)}" stroke="var(--border)" stroke-width="1"/>`;
    ticks += `<text x="${m.l - 8}" y="${py(yv) + 4}" text-anchor="end">${yv}</text>`;
  }
  const svg =
    `<svg viewBox="0 0 ${W} ${H}" width="100%" preserveAspectRatio="xMidYMid meet" role="img">` +
    ticks +
    line(theory ? (r => r.theory_min_sigs) : null, r => r.theory_min_sigs, "var(--muted)", true) +
    line(null, r => r.signatures, "var(--accent)", false) +
    dots(r => r.signatures, "var(--accent)") +
    `<text x="${(W) / 2}" y="${H - 6}" text-anchor="middle">leaked nonce bits per signature →</text>` +
    `<text transform="translate(14 ${H/2}) rotate(-90)" text-anchor="middle">signatures to recover key</text>` +
    `</svg>`;
  $("chart").innerHTML = svg;
  $("chartLegend").innerHTML =
    `<span style="color:var(--accent)">● measured (this build)</span> &nbsp; ` +
    `<span style="color:var(--muted)">- - information-theoretic floor ⌈bits/leak⌉</span>`;
  $("chartNote").textContent = d.note || "";
}
drawChart();
