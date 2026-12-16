"""Turn a response body into a flat {path: value} map so two responses can be compared by field."""
import json
import re
from urllib.parse import urlsplit, parse_qsl

ID_KEYS = ("id", "uuid", "key", "slug", "sku", "name")
_BRACKETS = re.compile(r"\[[^\]]*\]")
_URL_LIKE = re.compile(r"^(https?://|/)")


def wildcard(path):
    """'$.items[id=7].price' -> '$.items[*].price'"""
    return _BRACKETS.sub("[*]", path)


def parse_body(body, content_type=""):
    """Return ('json', obj) or ('text', str)."""
    text = body.decode("utf-8", "replace")
    stripped = text.lstrip()
    if "json" in content_type.lower() or stripped[:1] in ("{", "["):
        try:
            return "json", json.loads(text)
        except ValueError:
            pass
    return "text", text


def _list_key(items):
    """Find a key that uniquely identifies every dict in a list, so order does not matter."""
    if not items or not all(isinstance(i, dict) for i in items):
        return None
    for k in ID_KEYS:
        vals = [i.get(k) for i in items]
        if all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in vals) and len(set(vals)) == len(vals):
            return k
    return None


def _url_parts(value):
    """Split a URL-like string into its scheme, host, path segments and query parameters.

    A field that is a whole URL is often noisy end to end (a signed download link,
    for example, has a fresh signature and expiry on every call). Treating the whole
    string as one noisy value and dropping it hides that noise completely, which is
    correct, but it also throws away anything stable inside it, such as a user ID in
    the path or a resource ID in a query parameter. If that stable part should differ
    between two identities but does not, that is a leak, and it would otherwise never
    be checked. Returned as a flat {sub_key: sub_value} map.
    """
    try:
        sp = urlsplit(value)
    except ValueError:
        return {}
    parts = {}
    if sp.scheme:
        parts["scheme"] = sp.scheme
    if sp.netloc:
        parts["host"] = sp.netloc
    # Dot notation on purpose, not "[i]": each position is a distinct, fixed-meaning
    # part of the path (not a reorderable list item), and wildcard() strips "[...]"
    # to merge list items together. If path segments used brackets, three different
    # segments of the SAME field would collapse onto one "path[*]" key and only one
    # of them would end up judged for noise, hiding the others by accident.
    segments = [s for s in sp.path.split("/") if s]
    for i, seg in enumerate(segments):
        parts[f"path.{i}"] = seg
    for k, v in parse_qsl(sp.query, keep_blank_values=True):
        parts[f"query.{k}"] = v
    return parts


def flatten(obj, prefix="$"):
    out = {}

    def walk(o, p):
        if isinstance(o, dict):
            if not o:
                out[p] = {}
            for k, v in o.items():
                walk(v, f"{p}.{k}")
        elif isinstance(o, list):
            if not o:
                out[p] = []
                return
            key = _list_key(o)
            if key:
                for item in o:
                    walk(item, f"{p}[{key}={item[key]}]")
            elif all(not isinstance(i, (dict, list)) for i in o):
                for i, v in enumerate(sorted(o, key=lambda x: json.dumps(x, sort_keys=True))):
                    out[f"{p}[{i}]"] = v
            else:
                for i, item in enumerate(o):
                    walk(item, f"{p}[{i}]")
        else:
            out[p] = o
            if isinstance(o, str) and len(o) < 2000 and _URL_LIKE.match(o):
                for sub_key, sub_val in _url_parts(o).items():
                    out[f"{p}~{sub_key}"] = sub_val

    walk(obj, prefix)
    return out


# ---- text / html (used for non-JSON bodies) ----
_TEXT_NOISE = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b[0-9a-fA-F]{24,}\b"),
    re.compile(r"\b1[5-9]\d{8}(\d{3})?\b"),
    re.compile(r"(?i)(csrf|xsrf|nonce|token)[\"'=: ]+[A-Za-z0-9_\-+/=.]{12,}"),
]


def text_lines(text):
    """Set of normalized, non-empty lines. Timestamps, ids and tokens are masked."""
    lines = set()
    text = re.sub(r">\s*<", ">\n<", text)  # minified HTML: one element per line
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        for rx in _TEXT_NOISE:
            s = rx.sub("<X>", s)
        lines.add(s)
    return lines
