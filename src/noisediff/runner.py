"""Run one authorization comparison: baseline as owner, then the same request as the other user."""
import time

from . import classify as C
from .client import send
from .differ import diff_json, diff_text
from .normalize import flatten, parse_body, text_lines
from .noise import learn_json, learn_text
from .requests_io import apply_identity, graphql_operation


class BudgetExceeded(Exception):
    pass


class Budget:
    def __init__(self, limit):
        self.limit, self.used = limit, 0

    def take(self):
        if self.used >= self.limit:
            raise BudgetExceeded(f"Request limit reached ({self.limit}). Raise --max-requests if this is intended.")
        self.used += 1


def _graphql_denied(kind, obj):
    if kind != "json" or not isinstance(obj, dict) or not obj.get("errors"):
        return False
    data = obj.get("data")
    return data is None or (isinstance(data, dict) and all(v is None for v in data.values()))


def _structure(resp):
    kind, obj = parse_body(resp.body, resp.content_type)
    return kind, obj


def run_test(req, ident, scope, opts, budget, log=lambda *_: None):
    scope.check(req.url)
    label = req.label()
    n = max(2, int(opts.get("baseline", 4)))
    delay, timeout, verify = opts.get("delay", 0.5), opts.get("timeout", 15), not opts.get("insecure", False)
    res = {"endpoint": label, "method": req.method, "url": req.url, "source": req.source, "graphql": bool(graphql_operation(req))}

    def go(identity):
        budget.take()
        r = send(apply_identity(req, identity), timeout=timeout, verify=verify)
        if delay:
            time.sleep(delay)
        return r

    log(f"  baseline x{n} as owner ...")
    base = [go(ident["owner"]) for _ in range(n)]
    owner = base[0]
    log("  request as other user ...")
    other = go(ident["other"])
    anon = None
    if opts.get("check_anonymous"):
        log("  request without credentials ...")
        anon = go({"anonymous": True})

    res.update(owner_status=owner.status, other_status=other.status, anon_status=anon.status if anon else None)
    errs = [r.error for r in base + [other] + ([anon] if anon else []) if r.error]
    if errs:
        res.update(verdict=C.ERROR, verdict_text=C.VERDICT_TEXT[C.ERROR], reason=errs[0], noise=[], meaningful=[], matched=[],
                   overlap=0.0, raw_changed=0, noise_hidden=0, kind="none")
        return res

    kinds = [_structure(r) for r in base]
    kind = kinds[0][0]
    ok_owner = [k for k in kinds if k[0] == kind]
    ok_status = all(200 <= r.status < 300 for r in base)
    if kind == "json":
        flats = [flatten(o) for _, o in ok_owner]
        volatile = learn_json(flats, builtin=opts.get("builtin_noise", True)) if ok_status else {}
        o_flat = flats[0]
        ko, oo = _structure(other)
        denied = _graphql_denied(ko, oo)
        x_flat = flatten(oo) if (ko == "json" and 200 <= other.status < 300) else {}
        diff = diff_json(o_flat, x_flat, set(volatile))
        a_diff = None
        if anon is not None:
            ka, oa = _structure(anon)
            a_flat = flatten(oa) if (ka == "json" and 200 <= anon.status < 300) else {}
            a_diff = diff_json(o_flat, a_flat, set(volatile))
        noise = [{"path": p, "reason": why} for p, why in sorted(volatile.items())]
    else:
        sets = [text_lines(o if isinstance(o, str) else str(o)) for _, o in ok_owner]
        volatile = learn_text(sets) if ok_status else set()
        ko, oo = _structure(other)
        x_set = text_lines(oo if isinstance(oo, str) else str(oo)) if 200 <= other.status < 300 else set()
        diff = diff_text(sets[0], x_set, volatile)
        denied = False
        a_diff = None
        if anon is not None:
            ka, oa = _structure(anon)
            a_diff = diff_text(sets[0], text_lines(oa if isinstance(oa, str) else str(oa)) if 200 <= anon.status < 300 else set(), volatile)
        noise = [{"path": "line", "reason": f"line changed between identical requests: {l[:50]}"} for l in sorted(volatile)]

    verdict, reason = C.classify(owner.status, other.status, diff, a_diff, anon.status if anon else None, denied)
    show = opts.get("show_values", False)
    if kind == "json":
        sens = C.is_sensitive
        mk = lambda path, v: C.mask(v, show or not C.is_sensitive(path, v))
    else:  # text/HTML: mask every line by default, since any line may hold personal data
        sens = lambda path, v: C.line_sensitive(str(v))
        mk = lambda path, v: C.mask_line(str(v), show)
    matched = [{"path": p, "value": mk(p, v), "sensitive": sens(p, v)} for p, v in diff.same if C._informative(v)]
    matched.sort(key=lambda m: (not m["sensitive"], m["path"]))
    res.update(
        kind=kind, verdict=verdict, verdict_text=C.VERDICT_TEXT[verdict], reason=reason, overlap=round(diff.overlap, 3),
        raw_changed=diff.raw_changed, noise_hidden=diff.noise_hidden, noise=noise,
        meaningful=[{"path": p, "owner": mk(p, a), "other": mk(p, b)} for p, a, b in diff.changed][:50]
        + [{"path": p, "owner": mk(p, v), "other": "(missing)"} for p, v in diff.owner_only][:25]
        + [{"path": p, "owner": "(missing)", "other": mk(p, v)} for p, v in diff.other_only][:25],
        matched=matched[:40], matched_total=len(matched),
    )
    return res
