"""noisediff command line."""
import argparse
import glob
import json
import os
import sys
import time

from . import __version__
from .har import load_har
from .report import render_html, render_retest_html, render_retest_terminal, render_terminal, to_json
from .requests_io import load_identities, load_request
from .retest import build_retest, exit_code as retest_exit
from .runner import Budget, BudgetExceeded, run_test
from .scope import Scope, ScopeError


def _collect_paths(args):
    paths = list(args.req or [])
    if args.req_dir:
        paths += sorted(glob.glob(os.path.join(args.req_dir, "*")))
    return [p for p in paths if os.path.isfile(p)]


def _prepare(args):
    """Validate everything before a single request is sent. Raises ScopeError/ValueError/OSError."""
    scope = Scope(sum([a.split(",") for a in args.allow or []], []))
    ident = load_identities(args.identities)
    reqs = [load_request(p, args.scheme) for p in _collect_paths(args)]
    note = ""
    if args.har:
        har_reqs, skipped = load_har(args.har, scope=scope, include_unsafe=args.har_include_unsafe, url_contains=args.har_filter)
        reqs += har_reqs
        note = "HAR: " + f"{len(har_reqs)} request(s) imported; skipped " + ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in skipped.items() if n)
    if not reqs:
        raise ValueError("No requests. Use --req FILE, --req-dir DIR or --har FILE.")
    for r in reqs:
        scope.check(r.url)
    return scope, ident, reqs, note


def _execute(args, scope, ident, reqs):
    opts = dict(baseline=args.baseline, delay=args.delay, timeout=args.timeout, insecure=args.insecure,
                check_anonymous=args.check_anonymous, show_values=args.show_values, builtin_noise=not args.no_builtin_noise)
    budget = Budget(args.max_requests)
    log = (lambda m: print(m, file=sys.stderr)) if not args.quiet else (lambda m: None)
    results = []
    try:
        for r in reqs:
            if r.method not in ("GET", "HEAD") and not args.quiet:
                print(f"  note: {r.label()} is not a read-only request and will be sent {args.baseline + 1} times.", file=sys.stderr)
            log(f"[+] {r.label()}")
            results.append(run_test(r, ident, scope, opts, budget, log))
    except (BudgetExceeded, ScopeError) as e:
        print(f"noisediff: {e}", file=sys.stderr)
    meta = {"created": time.strftime("%Y-%m-%d %H:%M"), "allowed": scope.allowed, "requests_sent": budget.used, "options": opts}
    return results, meta, budget


def _write(path, text, label):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"Saved {label}: {path}")


def _run(args, retest=False):
    try:
        scope, ident, reqs, note = _prepare(args)
        previous = None
        if retest:
            with open(args.previous, "r", encoding="utf-8") as f:
                previous = json.load(f)
            if "results" not in previous:
                raise ValueError("--previous must be a results.json written by 'noisediff compare --json'.")
    except (ScopeError, ValueError, OSError) as e:
        print(f"noisediff: {e}", file=sys.stderr)
        return 2
    if note and not args.quiet:
        print(note, file=sys.stderr)
    results, meta, budget = _execute(args, scope, ident, reqs)
    if not results:
        return 2
    color = not args.no_color and sys.stdout.isatty()
    print(render_terminal(results, budget.used, color=color))
    code = 3 if any(r["verdict"] == "LIKELY_BOLA" for r in results) else 0
    if args.json:
        _write(args.json, to_json(results, meta), "JSON")
    if args.html:
        _write(args.html, render_html(results, meta), "HTML report")
    if retest:
        rt = build_retest(previous, results)
        print(render_retest_terminal(rt, color=color))
        if args.retest_html:
            _write(args.retest_html, render_retest_html(rt, results, meta), "retest report")
        code = retest_exit(rt)
    return code


def cmd_compare(args):
    return _run(args)


def cmd_retest(args):
    return _run(args, retest=True)


def cmd_ui(args):
    from .ui import serve_ui
    return serve_ui(args.port, open_browser=not args.no_browser)


def _common(c):
    c.add_argument("--req", action="append", help="Request file (raw HTTP or curl). Repeat for several.")
    c.add_argument("--req-dir", help="Folder of request files")
    c.add_argument("--har", help="Import requests from a HAR file (read-only requests only, credentials are stripped)")
    c.add_argument("--har-filter", help="Only HAR entries whose URL contains this text, e.g. /api/")
    c.add_argument("--har-include-unsafe", action="store_true",
                   help="Also import POST/PUT/PATCH/DELETE and GraphQL mutations. Each is replayed several times: labs only.")
    c.add_argument("--identities", required=True, help='JSON file with "owner" and "other" credentials')
    c.add_argument("--allow", action="append", help="Allowed host (required). Example: lab.example.test or *.example.test")
    c.add_argument("--scheme", default="https", choices=["http", "https"], help="Used when the request file has no full URL")
    c.add_argument("--baseline", type=int, default=4, help="Identical owner requests used to learn noise (default 4)")
    c.add_argument("--delay", type=float, default=0.5, help="Seconds between requests (default 0.5)")
    c.add_argument("--timeout", type=float, default=15)
    c.add_argument("--max-requests", type=int, default=100)
    c.add_argument("--check-anonymous", action="store_true", help="Also send the request without credentials to spot public data")
    c.add_argument("--show-values", action="store_true", help="Do not mask values in reports")
    c.add_argument("--no-builtin-noise", action="store_true", help="Learn noise only from baseline requests")
    c.add_argument("--insecure", action="store_true", help="Do not verify TLS certificates (labs only)")
    c.add_argument("--json", help="Write results to a JSON file")
    c.add_argument("--html", help="Write an HTML report")
    c.add_argument("--no-color", action="store_true")
    c.add_argument("--quiet", action="store_true")


def build_parser():
    p = argparse.ArgumentParser(prog="noisediff", description="Noise-aware response differ for authorization testing. "
                                "Use only on systems you are authorized to test.")
    p.add_argument("--version", action="version", version=f"noisediff {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare", help="Compare the owner's response with another user's response")
    _common(c)
    c.set_defaults(func=cmd_compare)
    r = sub.add_parser("retest", help="Run the same tests again and report what was fixed, what is still open and what regressed")
    _common(r)
    r.add_argument("--previous", required=True, help="results.json from an earlier 'compare' or 'retest' run (--json)")
    r.add_argument("--retest-html", help="Write the retest report (before/after) as HTML")
    r.set_defaults(func=cmd_retest)
    u = sub.add_parser("ui", help="Start the small web UI on 127.0.0.1 (this computer only)")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--no-browser", action="store_true")
    u.set_defaults(func=cmd_ui)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
