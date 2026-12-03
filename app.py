"""
app.py -- NonceLeak web demo backend.

Pure standard library (http.server). No pip install needed. Run:

    py app.py

then open the URL it prints (default http://127.0.0.1:8000).

The browser UI drives a single in-memory scenario (a victim key + a batch of
signatures). All heavy lifting is done by noncelib.py -- the real ECDSA + the
real lattice attack. Big integers are sent to the browser as hex strings so no
precision is lost.
"""
import json
import os
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import noncelib as nl

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORT = 8000

# ---- single in-memory scenario (localhost, single-user demo) ---------------
STATE = {
    "curve": None,     # Curve object
    "d": None,         # true private key (server-only secret)
    "Q": None,         # public key point
    "sigs": [],        # list[Signature]
    "leak": None,      # leaked bits used when signing (None for safe/reuse)
    "bias": "msb",     # "msb" | "lsb" nonce bias
    "mode": None,      # "biased" | "safe" | "reuse"
    "recovered": None, # last private key the attack pulled out (attacker side)
}
LOCK = threading.Lock()


def hexs(x):
    return hex(x)


def mask(x):
    h = hex(x)
    return h[:10] + "..." + h[-6:]


def sigs_payload(sigs, limit=200):
    out = []
    for i, s in enumerate(sigs[:limit]):
        out.append({
            "i": i,
            "msg": s.msg,
            "r": hexs(s.r),
            "s": hexs(s.s),
            "h": hexs(s.h),
        })
    return out


# ---- API handlers ----------------------------------------------------------
def api_generate(body):
    curve = nl.get_curve(body.get("curve", "secp256k1"))
    leak = int(body.get("leak", 32))
    bias = body.get("bias", "msb")
    if bias not in ("msb", "lsb"):
        bias = "msb"
    num = int(body.get("sigs", 14))
    num = max(2, min(num, 400))
    d, Q = nl.keygen(curve)
    sigs = nl.collect_signatures_biased(curve, d, num=num, leak_bits=leak,
                                        bias=bias)
    with LOCK:
        STATE.update(curve=curve, d=d, Q=Q, sigs=sigs, leak=leak, bias=bias,
                     mode="biased", recovered=None)
    return {
        "ok": True,
        "curve": curve.name,
        "bits": curve.bits,
        "leak": leak,
        "bias": bias,
        "num": len(sigs),
        "pub_x": hexs(Q[0]),
        "pub_y": hexs(Q[1]),
        "priv_masked": mask(d),
        "signatures": sigs_payload(sigs),
        "mode": "biased",
    }


def api_attack(body):
    with LOCK:
        curve, d, Q, sigs, leak, bias, mode = (
            STATE["curve"], STATE["d"], STATE["Q"], STATE["sigs"],
            STATE["leak"], STATE["bias"], STATE["mode"])
    if curve is None or not sigs:
        return {"ok": False, "error": "Generate a scenario first."}
    # For safe/reuse modes we still assume the leak the UI last used (or a
    # generous guess) so the attack is a fair like-for-like comparison.
    assumed = leak if leak else 32
    res = nl.attack(curve, sigs, leak_bits=assumed, Q=Q, bias=bias or "msb")
    if res.success:
        with LOCK:
            STATE["recovered"] = res.recovered_d
    payload = {
        "ok": True,
        "success": bool(res.success),
        "assumed_leak": assumed,
        "bias": bias or "msb",
        "lattice_dim": res.lattice_dim,
        "seconds": round(res.seconds, 3),
        "note": res.note,
        "num": len(sigs),
    }
    if res.success:
        payload["recovered"] = hexs(res.recovered_d)
        payload["true_key"] = hexs(d)
        payload["match"] = (res.recovered_d == d)
    return payload


def api_audit(body):
    with LOCK:
        curve, d, Q, sigs = (STATE["curve"], STATE["d"], STATE["Q"],
                             STATE["sigs"])
    if curve is None or not sigs:
        return {"ok": False, "error": "Generate a scenario first."}
    rep = nl.audit(curve, sigs, Q=Q)
    payload = {
        "ok": True,
        "verdict": rep.verdict,
        "reused_nonce": rep.reused_nonce,
        "tested_leak_bits": rep.tested_leak_bits,
        "details": rep.details,
    }
    if rep.recovered_d is not None:
        payload["recovered"] = hexs(rep.recovered_d)
        payload["match"] = (rep.recovered_d == d)
    return payload


def api_fix(body):
    with LOCK:
        curve, d, Q, sigs = (STATE["curve"], STATE["d"], STATE["Q"],
                             STATE["sigs"])
    if curve is None or d is None:
        return {"ok": False, "error": "Generate a scenario first."}
    num = len(sigs) if sigs else 14
    safe = nl.collect_signatures_safe(curve, d, num=num)
    with LOCK:
        STATE.update(sigs=safe, mode="safe", recovered=None)  # keep key & leak
    return {
        "ok": True,
        "mode": "safe",
        "num": len(safe),
        "signatures": sigs_payload(safe),
        "message": "Re-signed with RFC 6979 deterministic nonces (the fix).",
    }


def api_reuse(body):
    curve = nl.get_curve(body.get("curve", "secp256k1"))
    d, Q = nl.keygen(curve)
    h1 = nl.hash_msg(curve, b"transfer 10 coins to Alice")
    h2 = nl.hash_msg(curve, b"transfer 20 coins to Bob")
    k = nl.biased_nonce(curve, 0)  # full-size nonce, but reused
    r1, s1 = nl.sign_with_nonce(curve, d, h1, k)
    r2, s2 = nl.sign_with_nonce(curve, d, h2, k)
    sigs = [nl.Signature(r1, s1, h1, "tx-1"), nl.Signature(r2, s2, h2, "tx-2")]
    with LOCK:
        STATE.update(curve=curve, d=d, Q=Q, sigs=sigs, leak=None,
                     bias="msb", mode="reuse", recovered=None)
    return {
        "ok": True,
        "curve": curve.name,
        "pub_x": hexs(Q[0]),
        "priv_masked": mask(d),
        "num": 2,
        "signatures": sigs_payload(sigs),
        "same_r": (r1 == r2),
        "mode": "reuse",
    }


def api_forge(body):
    """Forge a signature on an attacker-chosen message with the recovered key.

    This is the point of the whole attack: once the private key is out, the
    attacker can sign anything and it verifies under the victim's public key.
    """
    with LOCK:
        curve, Q, recovered = STATE["curve"], STATE["Q"], STATE["recovered"]
    if curve is None:
        return {"ok": False, "error": "Generate a scenario first."}
    if recovered is None:
        return {"ok": False, "error": "Run the attack first to recover the key."}
    message = str(body.get("message", "")).strip() or "Pay 1000 coins to the attacker"
    message = message[:140]
    sig = nl.forge_signature(curve, recovered, message.encode("utf-8"))
    valid = nl.verify(curve, Q, sig.h, sig.r, sig.s)
    return {
        "ok": True,
        "message": message,
        "r": hexs(sig.r),
        "s": hexs(sig.s),
        "valid": bool(valid),
    }


def api_benchmark(body):
    path = os.path.join(HERE, "results", "benchmark.json")
    if os.path.exists(path):
        with open(path) as f:
            return {"ok": True, **json.load(f)}
    return {"ok": False, "error": "benchmark.json not found; run gen_benchmark.py"}


ROUTES = {
    "/api/generate": api_generate,
    "/api/attack": api_attack,
    "/api/audit": api_audit,
    "/api/fix": api_fix,
    "/api/reuse": api_reuse,
    "/api/forge": api_forge,
    "/api/benchmark": api_benchmark,
}

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # keep the console clean during the demo

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_file(self, relpath):
        safe = os.path.normpath(relpath).lstrip("\\/")
        full = os.path.join(HERE, safe)
        if not full.startswith(HERE) or not os.path.isfile(full):
            self._send(404, json.dumps({"error": "not found"}))
            return
        ext = os.path.splitext(full)[1].lower()
        ctype = STATIC_TYPES.get(ext, "application/octet-stream")
        with open(full, "rb") as f:
            self._send(200, f.read(), ctype)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/" or path == "/index.html":
            self._serve_file(os.path.join("templates", "index.html"))
        elif path.startswith("/static/"):
            self._serve_file(path[1:])
        elif path == "/api/benchmark":
            self._send(200, json.dumps(api_benchmark({})))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        path = self.path.split("?")[0]
        handler = ROUTES.get(path)
        if handler is None:
            self._send(404, json.dumps({"error": "unknown endpoint"}))
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._send(400, json.dumps({"error": "bad JSON"}))
            return
        try:
            result = handler(body)
        except Exception as exc:  # never crash the demo; surface the error
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        self._send(200, json.dumps(result))


def main():
    global PORT
    for port in range(PORT, PORT + 20):
        try:
            server = ThreadingHTTPServer((HOST, port), Handler)
            PORT = port
            break
        except OSError:
            continue
    else:
        raise SystemExit("No free port in range 8000-8019.")
    url = f"http://{HOST}:{PORT}"
    print("=" * 60)
    print("  NonceLeak web demo running")
    print(f"  Open:  {url}")
    print("  Press Ctrl+C to stop.")
    print("=" * 60)
    try:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
