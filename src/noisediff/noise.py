"""Learn which fields are volatile (they change even when nothing meaningful changed)."""
import re

from .normalize import wildcard

# Names that are per-request by nature. Used only as a safety net on top of the learned noise.
_BUILTIN = re.compile(
    r"(^|[._\-])(request_?id|trace_?id|span_?id|correlation_?id|nonce|csrf\w*|xsrf\w*|"
    r"server_?time|timestamp|etag|jti|iat|exp|signature|x_request_id)($|[._\-\]])",
    re.I,
)


def learn_json(baselines, builtin=True):
    """baselines: list of flat maps from identical requests. Returns {wildcard_path: reason}."""
    volatile = {}
    if not baselines:
        return volatile
    paths = set()
    for b in baselines:
        paths |= set(b)
    for p in paths:
        present = [b[p] for b in baselines if p in b]
        if len(present) != len(baselines):
            volatile.setdefault(wildcard(p), "present in some baseline responses only")
        elif any(v != present[0] for v in present[1:]):
            volatile.setdefault(wildcard(p), "changed between identical requests")
        elif builtin and _BUILTIN.search(p.split(".")[-1] if "." in p else p):
            volatile.setdefault(wildcard(p), "per-request field name")
    return volatile


def learn_text(baselines):
    """baselines: list of line sets. Lines not present in every baseline are noise."""
    if not baselines:
        return set()
    common = set.intersection(*baselines)
    return set.union(*baselines) - common
