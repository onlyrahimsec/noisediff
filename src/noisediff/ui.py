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
from .brand import BRAND_CSS_VARS, FOOTER_HTML, font_css, logo_img, logo_uri
from .har import parse_har
from .report import render_html, render_retest_html, to_json
from .retest import build_retest
from .requests_io import load_request_text, parse_credentials
from .runner import Budget, BudgetExceeded, run_test
from .scope import Scope, ScopeError

MAX_BODY = 30_000_000  # HAR files can be large
MAX_REQUESTS_CAP = 150

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NoiseDiff by Rahimsec</title><link rel="icon" href="__LOGO__"><style>__FONTS____VARS__
*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 var(--f-body);padding:28px 18px 40px;
background-image:radial-gradient(ellipse at 85% -10%,rgba(51,71,255,.07),transparent 55%),radial-gradient(ellipse at 10% 110%,rgba(175,255,0,.04),transparent 50%);background-attachment:fixed}
main{max-width:1040px;margin:0 auto}header{display:flex;align-items:center;gap:14px;margin-bottom:6px}header img{display:block}
h1{font:700 28px var(--f-head);margin:0;letter-spacing:-.01em}h1 em{color:var(--neon);font-style:normal}h1 small{font:400 13px var(--f-mono);color:var(--mut);margin-left:8px}
.sub{color:var(--mut);margin:0 0 18px}.warn{border:1px solid var(--red);color:var(--red);padding:9px 14px;margin-bottom:18px;font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--neon);padding:16px 18px;margin-bottom:16px}
.card h2{font:600 13px var(--f-head);text-transform:uppercase;letter-spacing:.07em;color:var(--neon);margin:0 0 10px}
.seg{display:inline-flex;border:1px solid var(--line);margin-bottom:12px}.seg button{background:transparent;color:var(--mut);border:0;padding:8px 16px;font:600 13px var(--f-head);cursor:pointer}
.seg button.on{background:var(--neon);color:#000}.seg button:not(.on):hover{color:var(--ink)}
label{display:block;font-weight:600;font-size:13px;margin:12px 0 4px}label small{font-weight:400;color:var(--mut);font-size:12px}.pfx{font:12.5px ui-monospace,monospace;color:var(--mut);background:rgba(127,127,127,.15);padding:4px 8px;border-radius:6px 6px 0 0;margin-top:4px}
.pfx+textarea{border-top-left-radius:0;border-top-right-radius:0;margin-top:0}
.hint{color:var(--mut);font-weight:400;font-size:12.5px}
textarea,input[type=text],input[type=number],select{width:100%;background:#050505;color:var(--ink);border:1px solid var(--line);padding:9px 11px;font:13px var(--f-mono)}
textarea{min-height:120px;resize:vertical}textarea:focus,input:focus,select:focus{outline:1px solid var(--neon);border-color:var(--neon)}
input[type=file]{width:100%;background:#050505;border:1px dashed var(--line);padding:14px;color:var(--ink2);font:13px var(--f-body)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.row{display:flex;gap:12px;flex-wrap:wrap}.row>div{flex:1;min-width:140px}
@media(max-width:760px){.grid{grid-template-columns:1fr}}
.chk{display:flex;gap:9px;align-items:flex-start;margin:10px 0}.chk input{margin-top:5px;accent-color:#afff00}.chk label{margin:0;font-weight:500}
.danger{color:var(--red);font-size:12.5px}.go{background:var(--neon);color:#000;border:0;padding:12px 26px;font:700 14px var(--f-head);cursor:pointer}
.go:disabled{opacity:.5;cursor:wait}.go:hover:not(:disabled){filter:brightness(1.08)}
#msg{margin:12px 0;color:var(--ink2);white-space:pre-wrap;font-size:14px}#msg.err{color:var(--red)}
.dl{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.dl a{border:1px solid var(--neon);color:var(--neon);padding:7px 14px;text-decoration:none;font:600 13px var(--f-head)}.dl a:hover{background:rgba(175,255,0,.1)}
iframe{width:100%;height:82vh;border:1px solid var(--line);background:#000}[hidden]{display:none!important}
footer{color:var(--mut);font-size:12.5px;margin-top:24px;border-top:1px solid var(--line);padding-top:14px}footer b{color:var(--neon);font-weight:600}
</style></head><body><main>
<header>__LOGOIMG__<h1>Noise<em>Diff</em><small>v__VER__</small></h1></header>
<p class="sub">Noise-aware authorization testing. Runs only on this computer.</p>
<div class="warn">Authorized targets only. Requests go from your computer to the hosts you list under Scope, nothing else. Nothing is saved to disk.</div>

<div class="card"><h2>1. What do you want to do?</h2>
<div class="seg" id="modeSeg"><button class="on" data-v="compare">Compare</button><button data-v="retest">Retest</button></div>
<div class="hint" id="modeHint">Compare: test whether another user can read the owner's data.</div>
<div id="prevBox" hidden><label>Earlier results <small>the results.json you downloaded after the first run</small></label>
<div class="seg" id="prevSeg"><button class="on" data-v="session">Last run in this session</button><button data-v="upload">Upload results.json</button></div>
<div id="prevSessionNote" class="hint"></div><input type="file" id="prevFile" accept=".json,application/json" hidden></div></div>

<div class="card"><h2>2. Requests</h2>
<div class="seg" id="srcSeg"><button class="on" data-v="paste">Paste request</button><button data-v="har">Import HAR file</button></div>
<div id="pasteBox"><label>Requests <small>raw HTTP or curl, using the owner's own object. Separate several with a line that has only ###</small></label>
<textarea id="reqs" spellcheck="false" placeholder="GET /api/orders/1042 HTTP/1.1&#10;Host: app.example.test&#10;Accept: application/json"></textarea></div>
<div id="harBox" hidden><label>HAR file <small>Browser DevTools, Network tab, Save all as HAR</small></label><input type="file" id="harFile" accept=".har,.json,application/json">
<div class="hint" id="harInfo">Only read-only requests are imported (GET and GraphQL queries). Hosts outside Scope are skipped. Saved tokens and cookies are removed.</div>
<label>Only URLs containing <small>optional, for example /api/</small></label><input type="text" id="harFilter" placeholder="/api/">
<div class="chk"><input type="checkbox" id="harUnsafe"><label for="harUnsafe">Also import POST, PUT, PATCH, DELETE and GraphQL mutations
<div class="danger">Each request is sent several times. A repeated write can change real data. Labs you can reset only.</div></label></div></div></div>

<div class="card"><h2>3. Two users</h2><div class="grid">
<div><label>Owner token <small>paste only the token</small></label><div class="pfx">Authorization: Bearer</div><textarea id="owner" spellcheck="false" placeholder="paste the owner's token here (eyJ...)"></textarea></div>
<div><label>Other user token <small>paste only the token</small></label><div class="pfx">Authorization: Bearer</div><textarea id="other" spellcheck="false" placeholder="paste the other user's token here (eyJ...)"></textarea></div></div>
<div class="hint">The words "Authorization: Bearer" are added for you. For a cookie or an API key, write the full line instead, for example <code>Cookie: session=abc</code>.</div></div>

<div class="card"><h2>4. Scope and options</h2><div class="row">
<div style="flex:2"><label>Scope: allowed hosts <small>required, comma separated</small></label><input type="text" id="allow" placeholder="app.example.test"></div>
<div><label>Scheme <small>for pasted requests</small></label><select id="scheme"><option>https</option><option>http</option></select></div>
<div><label>Baseline requests</label><input type="number" id="baseline" min="2" max="10" value="4"></div>
<div><label>Delay (seconds)</label><input type="number" id="delay" min="0" step="0.1" value="0.5"></div></div>
<div class="chk"><input type="checkbox" id="anon" checked><label for="anon">Also send without credentials (detects public data)</label></div>
<div class="chk"><input type="checkbox" id="show"><label for="show">Show real values <span class="hint">(default: masked)</span></label></div></div>

<button class="go" id="go">Run test</button><div id="msg"></div>
<div class="dl" id="dl" hidden></div><iframe id="out" hidden sandbox="" title="report"></iframe>
<footer>__FOOTER__</footer>
<script nonce="__NONCE__">
const T="__TOKEN__",$=id=>document.getElementById(id);let mode="compare",src="paste",prev="session",harText=null,prevJson=null,hasSession=false;
function seg(id,fn){const el=$(id);el.onclick=e=>{const b=e.target.closest("button");if(!b)return;[...el.children].forEach(x=>x.classList.toggle("on",x===b));fn(b.dataset.v)}}
const HINT={compare:"Compare: test whether another user can read the owner's data.",retest:"Retest: run the same tests again after a fix and see what is fixed, still open or regressed."};
function refresh(){$("prevBox").hidden=mode!=="retest";$("modeHint").textContent=HINT[mode];$("pasteBox").hidden=src!=="paste";$("harBox").hidden=src!=="har";
$("prevFile").hidden=prev!=="upload";$("prevSessionNote").hidden=prev!=="session";
$("prevSessionNote").textContent=hasSession?"The previous run from this window will be used as 'before'.":"No earlier run in this session yet. Run Compare first, or upload a results.json.";
$("go").textContent=mode==="retest"?"Run retest":"Run test"}
seg("modeSeg",v=>{mode=v;refresh()});seg("srcSeg",v=>{src=v;refresh()});seg("prevSeg",v=>{prev=v;refresh()});
const readText=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result);r.onerror=()=>no(r.error);r.readAsText(f)});
$("harFile").onchange=async e=>{const f=e.target.files[0];harText=null;if(!f)return;try{harText=await readText(f);const n=((JSON.parse(harText).log||{}).entries||[]).length;
$("harInfo").textContent=f.name+": "+n+" entries loaded. Only safe requests inside Scope will be used."}catch(x){harText=null;$("harInfo").textContent="That file could not be read as a HAR file."}};
$("prevFile").onchange=async e=>{const f=e.target.files[0];prevJson=null;if(!f)return;try{prevJson=JSON.parse(await readText(f))}catch(x){$("msg").className="err";$("msg").textContent="That is not a valid results.json."}};
$("go").onclick=async()=>{const b=$("go"),m=$("msg");m.className="";m.textContent="Running... several requests are sent per endpoint.";b.disabled=true;$("out").hidden=true;$("dl").hidden=true;
try{const body={mode,source:src,requests:$("reqs").value,har:src==="har"?harText:null,har_filter:$("harFilter").value,har_include_unsafe:$("harUnsafe").checked,
previous:mode==="retest"&&prev==="upload"?prevJson:null,previous_from_session:mode==="retest"&&prev==="session",owner:$("owner").value,other:$("other").value,
allow:$("allow").value,scheme:$("scheme").value,baseline:+$("baseline").value,delay:+$("delay").value,check_anonymous:$("anon").checked,show_values:$("show").checked};
const r=await fetch("/api/run",{method:"POST",headers:{"Content-Type":"application/json","X-NoiseDiff-Token":T},body:JSON.stringify(body)});
const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);m.textContent=d.summary;hasSession=true;refresh();
const q="?t="+encodeURIComponent(T);$("dl").innerHTML='<a href="/download/report.html'+q+'">Download HTML report</a><a href="/download/results.json'+q+'">Download results.json</a>';$("dl").hidden=false;
$("out").src="/report"+q+"&v="+Date.now();$("out").hidden=false;
}catch(e){m.className="err";m.textContent="Error: "+e.message}b.disabled=false};
refresh();
</script></main></body></html>"""


def _parse_headers(text, who="credentials"):
    return parse_credentials(text, who)


class UIState:
    def __init__(self, port):
        self.token = secrets.token_urlsafe(24)
        self.port = port
        self.report_html = "<p style='font-family:sans-serif'>No report yet.</p>"
        self.results_json = None
        self.last_results = None  # the previous run, kept in memory only, used as 'before' for a retest
        self.lock = threading.Lock()

    def host_ok(self, host):
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def run(self, data):
        """Run the tests described by the form. Returns (summary, report_html). Raises ValueError/ScopeError."""
        scope = Scope([a for a in re.split(r"[,\s]+", str(data.get("allow", ""))) if a])
        scheme = "http" if data.get("scheme") == "http" else "https"
        notes = []
        if data.get("source") == "har":
            if not data.get("har"):
                raise ValueError("Choose a HAR file first.")
            try:
                har = json.loads(data["har"])
            except ValueError:
                raise ValueError("The HAR file is not valid JSON.")
            reqs, skipped = parse_har(har, scope=scope, include_unsafe=bool(data.get("har_include_unsafe")),
                                      url_contains=(data.get("har_filter") or "").strip() or None)
            left = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in skipped.items() if n)
            notes.append(f"HAR: {len(reqs)} request(s) imported" + (f"; skipped {left}." if left else "."))
            if not reqs:
                hosts = getattr(skipped, "hosts", {})
                hint = ""
                if hosts:
                    shown = ", ".join(f"{h} ({n})" for h, n in sorted(hosts.items(), key=lambda x: -x[1])[:6])
                    hint = (f" Hosts outside Scope: {shown}. Add the host you want to Scope "
                            f"(for example: {sorted(hosts, key=hosts.get, reverse=True)[0].split(':')[0]}).")
                raise ValueError("No usable requests in the HAR file. " + (f"Skipped: {left}." if left else "") +
                                 hint + " Or check the URL filter.")
        else:
            blocks = [b for b in re.split(r"(?m)^\s*###\s*$", str(data.get("requests", ""))) if b.strip()]
            if not blocks:
                raise ValueError("Paste at least one request.")
            reqs = [load_request_text(b, scheme) for b in blocks]
        owner, n1 = parse_credentials(data.get("owner"), "Owner")
        other, n2 = parse_credentials(data.get("other"), "Other user")
        notes.extend(n1 + n2)
        if not owner or not other:
            raise ValueError("Both the owner's and the other user's credentials are needed. Paste only the token.")
        previous = None
        if data.get("mode") == "retest":
            previous = data.get("previous") or (self.last_results if data.get("previous_from_session") else None)
            if not isinstance(previous, dict) or "results" not in previous:
                raise ValueError("No earlier results. Run Compare first, or upload the results.json from an earlier run.")
        for r in reqs:
            scope.check(r.url)
        ident = {"owner": {"headers": owner}, "other": {"headers": other}}
        opts = dict(baseline=max(2, min(10, int(data.get("baseline", 4)))), delay=max(0.0, float(data.get("delay", 0.5))), timeout=15,
                    insecure=False, check_anonymous=bool(data.get("check_anonymous")), show_values=bool(data.get("show_values")),
                    builtin_noise=True)
        budget = Budget(MAX_REQUESTS_CAP)
        results = []
        try:
            for r in reqs:
                results.append(run_test(r, ident, scope, opts, budget))
        except (BudgetExceeded, ScopeError) as e:
            notes.append(f"Stopped early: {e}")
        if not results:
            raise ValueError(" ".join(notes) or "Nothing was tested.")
        meta = {"created": time.strftime("%Y-%m-%d %H:%M"), "allowed": scope.allowed, "requests_sent": budget.used}
        counts = {}
        if previous is not None:
            rt = build_retest(previous, results)
            for st, n in rt["counts"].items():
                counts[st.replace("_", " ").lower()] = n
            report = render_retest_html(rt, results, meta)
        else:
            for r in results:
                counts[r["verdict_text"]] = counts.get(r["verdict_text"], 0) + 1
            report = render_html(results, meta)
        self.results_json = to_json(results, meta)
        self.last_results = json.loads(self.results_json)
        summary = f"{len(results)} endpoint(s), {budget.used} request(s). " + "; ".join(f"{n} x {t}" for t, n in counts.items()) + "."
        if notes:
            summary += "\n" + "\n".join(notes)
        summary += "\nNoiseDiff only suggests. Confirm every result by hand."
        return summary, report


def make_handler(state):
    class H(BaseHTTPRequestHandler):
        server_version = "NoiseDiffUI"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", csp=None, extra=None):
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
            for k, v in (extra or {}).items():
                self.send_header(k, v)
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
            if u.path not in ("/", "/report", "/download/report.html", "/download/results.json"):
                return self._json(404, {"error": "not found"})
            if not self._guard(token):
                return
            if u.path == "/":
                nonce = secrets.token_urlsafe(12)
                page = (PAGE.replace("__FONTS__", font_css()).replace("__VARS__", BRAND_CSS_VARS).replace("__LOGOIMG__", logo_img(40))
                        .replace("__LOGO__", logo_uri()).replace("__FOOTER__", FOOTER_HTML)
                        .replace("__TOKEN__", state.token).replace("__NONCE__", nonce).replace("__VER__", __version__))
                self._send(200, page, csp=f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                                          f"font-src data:; img-src data:; connect-src 'self'; frame-src 'self'; form-action 'none'; base-uri 'none'")
            elif u.path == "/report":
                self._send(200, state.report_html, csp="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; "
                                                       "frame-ancestors 'self'")
            elif u.path == "/download/report.html":
                self._send(200, state.report_html, extra={"Content-Disposition": 'attachment; filename="noisediff-report.html"'})
            elif state.results_json is None:
                self._json(404, {"error": "No results yet."})
            else:
                self._send(200, state.results_json, "application/json", extra={"Content-Disposition": 'attachment; filename="results.json"'})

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
