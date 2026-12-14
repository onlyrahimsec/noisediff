"""Import requests from a HAR file (browser DevTools "Save all as HAR", or Burp/Caido exports)."""
import json
import os
from urllib.parse import urlsplit

from .requests_io import AUTH_HEADERS, CONDITIONAL_HEADERS, Req, graphql_operation

SAFE_METHODS = ("GET", "HEAD")
STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4", ".mp3")
_DROP = {"host", "content-length", "connection", "accept-encoding", "pragma", "cache-control", "origin", "referer"} | set(AUTH_HEADERS) | set(CONDITIONAL_HEADERS)


def _is_graphql_query(req):
    """A GraphQL POST that is a query (not a mutation or subscription)."""
    if not graphql_operation(req):
        return False
    try:
        q = str(json.loads(req.body.decode("utf-8", "replace")).get("query", "")).lstrip()
    except ValueError:
        return False
    return not q.startswith(("mutation", "subscription"))


def load_har(path, scope=None, include_unsafe=False, url_contains=None):
    with open(path, "r", encoding="utf-8") as f:
        return parse_har(json.load(f), scope, include_unsafe, url_contains, source=os.path.basename(path))


class SkipCounts(dict):
    """Counts of skipped entries. `.hosts` says which hosts were out of scope and how many each."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.hosts = {}


def parse_har(data, scope=None, include_unsafe=False, url_contains=None, source="har"):
    """Return (requests, skipped) where skipped counts why entries were left out.

    By default only safe requests are kept: GET/HEAD and GraphQL queries. POST/PUT/PATCH/DELETE and
    GraphQL mutations are skipped, because NoiseDiff repeats each request several times and a replayed
    write could change real data. Use include_unsafe only on a lab you can reset.
    Credentials are stripped; the identities file supplies them.
    """
    entries = ((data or {}).get("log") or {}).get("entries") if isinstance(data, dict) else None
    if entries is None:
        raise ValueError("Not a HAR file (no log.entries).")
    skipped = SkipCounts({"out_of_scope": 0, "static": 0, "unsafe_method": 0, "duplicate": 0, "filtered": 0})
    seen, out = set(), []
    for e in entries:
        rq = e.get("request") or {}
        method, url = str(rq.get("method", "GET")).upper(), rq.get("url", "")
        if not url.lower().startswith(("http://", "https://")):
            continue
        if scope is not None and not scope.allows(url):
            skipped["out_of_scope"] += 1
            host = urlsplit(url).netloc.lower()
            skipped.hosts[host] = skipped.hosts.get(host, 0) + 1
            continue
        if urlsplit(url).path.lower().endswith(STATIC_EXT):
            skipped["static"] += 1
            continue
        if url_contains and url_contains not in url:
            skipped["filtered"] += 1
            continue
        headers = [(h["name"], h["value"]) for h in rq.get("headers", [])
                   if h.get("name") and not h["name"].startswith(":") and h["name"].lower() not in _DROP]
        body = ((rq.get("postData") or {}).get("text") or "").encode("utf-8")
        req = Req(method, url, headers, body, source=source)
        if method not in SAFE_METHODS and not _is_graphql_query(req) and not include_unsafe:
            skipped["unsafe_method"] += 1
            continue
        key = (method, url, body)
        if key in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(key)
        out.append(req)
    return out, skipped
