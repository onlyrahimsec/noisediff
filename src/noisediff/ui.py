"""Small local web UI. Listens on 127.0.0.1 only and requires a random per-run token.

Protections: bound to loopback; Host header must be 127.0.0.1/localhost with our port (blocks DNS rebinding);
every call needs the secret token (blocks other websites from driving the tool); Origin must match when sent;
the same scope guard, request budget and masking as the CLI apply. Nothing is written to disk.
"""
import json
import re
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .report import render_html
from .requests_io import load_request_text
from .runner import Budget, BudgetExceeded, run_test
from .scope import Scope, ScopeError

MAX_BODY = 1_000_000
MAX_REQUESTS_CAP = 150

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NoiseDiff</title><style>
:root{--bg:#000;--card:#0b0b0b;--line:#2b2b2b;--ink:#eee;--mut:#9a9a9a;--neon:#afff00;--red:#ff5a5a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,Segoe UI,Arial,sans-serif;padding:28px 18px}
main{max-width:1000px;margin:0 auto}h1{font-size:26px;margin:0 0 2px}h1 em{color:var(--neon);font-style:normal}.sub{color:var(--mut);margin-bottom:18px}
.warn{border:1px solid var(--red);color:var(--red);padding:8px 12px;margin-bottom:16px;font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:760px){.grid{grid-template-columns:1fr}}
label{display:block;font-weight:600;font-size:13px;margin:12px 0 4px;color:var(--ink)}small{color:var(--mut);font-weight:400}
textarea,input,select{width:100%;background:var(--card);color:var(--ink);border:1px solid var(--line);padding:8px 10px;font:13px ui-monospace,Consolas,monospace}
textarea{min-height:120px;resize:vertical}textarea:focus,input:focus{outline:1px solid var(--neon)}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:end}.row>div{flex:1;min-width:130px}.chk{display:flex;gap:8px;align-items:center;margin:12px 0}.chk input{width:auto}.chk label{margin:0}
button{background:var(--neon);color:#000;border:0;padding:11px 22px;font:700 14px system-ui;cursor:pointer;margin-top:14px}button:disabled{opacity:.5;cursor:wait}
#msg{margin-top:12px;color:var(--mut);white-space:pre-wrap}#msg.err{color:var(--red)}iframe{width:100%;height:80vh;border:1px solid var(--line);margin-top:16px;background:#000}
a{color:var(--neon)}</style></head><body><main>
<h1>Noise<em>Diff</em> <small>v__VER__</small></h1><div class="sub">Noise-aware authorization testing. Runs only on this computer.</div>
<div class="warn">Authorized targets only. Requests are sent from your computer to the hosts you list below, nothing else. Nothing is saved to disk.</div>
<label>Requests <small>raw HTTP or curl, owner's own object. Separate several with a line containing only ###</small></label>
<textarea id="reqs" spellcheck="false" placeholder="GET /api/orders/1042 HTTP/1.1&#10;Host: app.example.test&#10;Accept: application/json"></textarea>
<div class="grid"><div><label>Owner credentials <small>one header per line</small></label>
<textarea id="owner" spellcheck="false" placeholder="Authorization: Bearer OWNER_TOKEN"></textarea></div>
<div><label>Other user credentials <small>one header per line</small></label>
<textarea id="other" spellcheck="false" placeholder="Authorization: Bearer OTHER_TOKEN"></textarea></div></div>
<div class="row"><div><label>Allowed hosts <small>required, comma separated</small></label><input id="allow" placeholder="app.example.test"></div>
<div><label>Scheme</label><select id="scheme"><option>https</option><option>http</option></select></div>
<div><label>Baseline requests</label><input id="baseline" type="number" min="2" max="10" value="4"></div>
<div><label>Delay (seconds)</label><input id="delay" type="number" min="0" step="0.1" value="0.5"></div></div>
<div class="chk"><input id="anon" type="checkbox" checked><label for="anon">Also send without credentials (detects public data)</label></div>
<div class="chk"><input id="show" type="checkbox"><label for="show">Show real values (default: masked)</label></div>
<button id="go">Run test</button><div id="msg"></div><iframe id="out" hidden sandbox="" title="report"></iframe>
<script nonce="__NONCE__">
const T="__TOKEN__",$=id=>document.getElementById(id);
$("go").onclick=async()=>{const b=$("go"),m=$("msg");m.className="";m.textContent="Running... this sends several requests per endpoint.";b.disabled=true;$("out").hidden=true;
try{const r=await fetch("/api/run",{method:"POST",headers:{"Content-Type":"application/json","X-NoiseDiff-Token":T},body:JSON.stringify({
requests:$("reqs").value,owner:$("owner").value,other:$("other").value,allow:$("allow").value,scheme:$("scheme").value,
baseline:+$("baseline").value,delay:+$("delay").value,check_anonymous:$("anon").checked,show_values:$("show").checked})});
const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);
m.textContent=d.summary+"\nNoiseDiff only suggests. Confirm every result by hand.";
$("out").src="/report?t="+encodeURIComponent(T)+"&v="+Date.now();$("out").hidden=false;
}catch(e){m.className="err";m.textContent="Error: "+e.message}b.disabled=false};
</script></main></body></html>"""


def _parse_headers(text):
    out = {}
    for line in (text or "").splitlines():
        if ":" in line and line.strip():
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


class UIState:
    def __init__(self, port):
        self.token = secrets.token_urlsafe(24)
        self.port = port
        self.report_html = "<p style='font-family:sans-serif'>No report yet.</p>"
        self.lock = threading.Lock()

    def host_ok(self, host):
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def run(self, data):
        """Run the tests described by the form. Returns (summary, report_html). Raises ValueError/ScopeError."""
        scope = Scope([a for a in re.split(r"[,\s]+", str(data.get("allow", ""))) if a])
        blocks = [b for b in re.split(r"(?m)^\s*###\s*$", str(data.get("requests", ""))) if b.strip()]
        if not blocks:
            raise ValueError("Paste at least one request.")
        scheme = "http" if data.get("scheme") == "http" else "https"
        reqs = [load_request_text(b, scheme) for b in blocks]
        owner, other = _parse_headers(data.get("owner")), _parse_headers(data.get("other"))
        if not owner or not other:
            raise ValueError("Both the owner's and the other user's credentials are needed.")
        for r in reqs:
            scope.check(r.url)
        ident = {"owner": {"headers": owner}, "other": {"headers": other}}
        opts = dict(baseline=max(2, min(10, int(data.get("baseline", 4)))), delay=max(0.0, float(data.get("delay", 0.5))), timeout=15,
                    insecure=False, check_anonymous=bool(data.get("check_anonymous")), show_values=bool(data.get("show_values")),
                    builtin_noise=True)
        budget = Budget(MAX_REQUESTS_CAP)
        results = []
        note = ""
        try:
            for r in reqs:
                results.append(run_test(r, ident, scope, opts, budget))
        except (BudgetExceeded, ScopeError) as e:
            note = f" Stopped early: {e}"
        if not results:
            raise ValueError(note.strip() or "Nothing was tested.")
        meta = {"created": time.strftime("%Y-%m-%d %H:%M"), "allowed": scope.allowed, "requests_sent": budget.used}
        counts = {}
        for r in results:
            counts[r["verdict_text"]] = counts.get(r["verdict_text"], 0) + 1
        summary = f"{len(results)} endpoint(s), {budget.used} request(s). " + "; ".join(f"{n} x {t}" for t, n in counts.items()) + "." + note
        return summary, render_html(results, meta)


def make_handler(state):
    class H(BaseHTTPRequestHandler):
        server_version = "NoiseDiffUI"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", csp=None):
            b = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            if csp:
                self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(b)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj), "application/json")

        def _guard(self, token):
            if not state.host_ok(self.headers.get("Host", "")):
                self._json(403, {"error": "Bad Host header."})
                return False
            origin = self.headers.get("Origin")
            if origin and origin not in (f"http://127.0.0.1:{state.port}", f"http://localhost:{state.port}"):
                self._json(403, {"error": "Bad Origin."})
                return False
            if not token or not secrets.compare_digest(token, state.token):
                self._json(403, {"error": "Missing or wrong token. Open the exact link printed in the terminal."})
                return False
            return True

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            token = (q.get("t") or [""])[0]
            if u.path not in ("/", "/report") or not self._guard(token):
                if u.path not in ("/", "/report"):
                    self._json(404, {"error": "not found"})
                return
            if u.path == "/":
                nonce = secrets.token_urlsafe(12)
                page = PAGE.replace("__TOKEN__", state.token).replace("__NONCE__", nonce).replace("__VER__", __version__)
                self._send(200, page, csp=f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                                           f"connect-src 'self'; frame-src 'self'; form-action 'none'; base-uri 'none'")
            else:
                self._send(200, state.report_html, csp="default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")

        def do_POST(self):
            if urlsplit(self.path).path != "/api/run":
                return self._json(404, {"error": "not found"})
            if not self._guard(self.headers.get("X-NoiseDiff-Token", "")):
                return
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self._json(415, {"error": "JSON only."})
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n > MAX_BODY:
                    return self._json(413, {"error": "Request too large."})
                data = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json(400, {"error": "Bad JSON."})
            if not state.lock.acquire(blocking=False):
                return self._json(429, {"error": "A test is already running."})
            try:
                summary, rep = state.run(data)
                state.report_html = rep
                self._json(200, {"summary": summary})
            except (ScopeError, ValueError) as e:
                self._json(400, {"error": str(e)})
            except Exception as e:  # keep the server alive, show a short message
                self._json(500, {"error": f"Unexpected error: {type(e).__name__}: {e}"})
            finally:
                state.lock.release()

    return H


def make_server(port=8765):
    state = UIState(port)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    state.port = srv.server_address[1]
    return srv, state


def serve_ui(port=8765, open_browser=True):
    try:
        srv, state = make_server(port)
    except OSError as e:
        print(f"noisediff: cannot start the UI on port {port}: {e}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{state.port}/?t={state.token}"
    print(f"NoiseDiff UI {__version__} is running. Open this link (it contains a secret token):\n\n  {url}\n\n"
          "Listening on 127.0.0.1 only. Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()
    return 0
