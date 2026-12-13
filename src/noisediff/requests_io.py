"""Read a request from a raw HTTP file or a curl command, and apply identities."""
import json
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class Req:
    method: str
    url: str
    headers: list = field(default_factory=list)  # list of (name, value)
    body: bytes = b""
    source: str = ""

    def label(self):
        path = urlsplit(self.url).path or "/"
        q = urlsplit(self.url).query
        op = graphql_operation(self)
        base = f"{self.method} {path}" + (f"?{q}" if q and len(q) < 40 else "")
        return f"{base} [{op}]" if op else base


def graphql_operation(req):
    """Return the GraphQL operation name if the body looks like a GraphQL request."""
    if not req.body or req.method.upper() != "POST":
        return None
    try:
        data = json.loads(req.body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if isinstance(data, dict) and "query" in data:
        if data.get("operationName"):
            return str(data["operationName"])
        m = re.search(r"(query|mutation)\s+(\w+)", str(data["query"]))
        return m.group(2) if m else "graphql"
    return None


def parse_raw(text, scheme="https"):
    text = text.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = [l for l in head.split("\n") if l.strip()]
    if not lines:
        raise ValueError("Empty request file")
    m = re.match(r"^(\S+)\s+(\S+)(?:\s+HTTP/[\d.]+)?\s*$", lines[0])
    if not m:
        raise ValueError(f"Cannot read request line: {lines[0]!r}")
    method, target = m.group(1).upper(), m.group(2)
    headers = []
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers.append((k.strip(), v.strip()))
    if target.lower().startswith(("http://", "https://")):
        url = target
    else:
        host = next((v for k, v in headers if k.lower() == "host"), None)
        if not host:
            raise ValueError("Request has no Host header and no absolute URL")
        url = f"{scheme}://{host}{target}"
    return Req(method, url, headers, body.encode("utf-8") if body.strip() else b"")


def parse_curl(text):
    text = re.sub(r"\\\s*\n", " ", text.strip())
    parts = shlex.split(text)
    if not parts or parts[0] != "curl":
        raise ValueError("Not a curl command")
    method, url, headers, body = None, None, [], None
    i = 1
    while i < len(parts):
        p = parts[i]
        if p in ("-X", "--request"):
            method = parts[i + 1].upper(); i += 2
        elif p in ("-H", "--header"):
            k, _, v = parts[i + 1].partition(":"); headers.append((k.strip(), v.strip())); i += 2
        elif p in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii"):
            body = parts[i + 1]; i += 2
        elif p in ("-b", "--cookie"):
            headers.append(("Cookie", parts[i + 1])); i += 2
        elif p in ("--url",):
            url = parts[i + 1]; i += 2
        elif p.startswith("-"):
            i += 1
        else:
            url = p; i += 1
    if not url:
        raise ValueError("curl command has no URL")
    if method is None:
        method = "POST" if body is not None else "GET"
    return Req(method, url, headers, (body or "").encode("utf-8"))


def load_request_text(text, scheme="https"):
    return parse_curl(text) if text.lstrip().startswith("curl") else parse_raw(text, scheme)


def load_request(path, scheme="https"):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        req = load_request_text(f.read(), scheme)
    req.source = path
    return req


# ---- identities ----
AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token", "proxy-authorization")
# Cache validators copied from a browser make the server answer 304 with no body, so they are never replayed.
CONDITIONAL_HEADERS = ("if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range")


def load_identities(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if "owner" not in data or "other" not in data:
        raise ValueError('identities file needs "owner" and "other" entries')
    return data


def apply_identity(req, identity):
    """Return a copy of req with the identity's headers applied.

    identity: {"headers": {...}, "cookie": "a=b", "remove": ["Authorization"]}
    Credentials already inside the request (Authorization, Cookie, API-key headers) are ALWAYS removed,
    so a token saved in a request file or HAR can never leak into the other identity's request.
    Each identity must supply its own credentials. "anonymous": true sends none.
    """
    identity = identity or {}
    drop = {h.lower() for h in identity.get("remove", [])} | set(AUTH_HEADERS) | set(CONDITIONAL_HEADERS)
    set_headers = dict(identity.get("headers", {}))
    if identity.get("cookie"):
        set_headers["Cookie"] = identity["cookie"]
    replaced = {k.lower() for k in set_headers}
    out = [(k, v) for k, v in req.headers
           if k.lower() not in drop and k.lower() not in replaced
           and k.lower() not in ("content-length", "host", "accept-encoding", "connection")]
    out += list(set_headers.items())
    return Req(req.method, req.url, out, req.body, req.source)
