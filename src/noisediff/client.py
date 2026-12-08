"""Tiny HTTP client. It never follows redirects, so a redirect cannot leave the allowed scope."""
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from . import __version__


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


@dataclass
class Resp:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    elapsed: float = 0.0

    @property
    def content_type(self):
        return self.headers.get("content-type", "")


def send(req, timeout=15.0, verify=True, max_bytes=2_000_000):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    r = urllib.request.Request(req.url, data=req.body or None, method=req.method)
    has_ua = False
    for k, v in req.headers:
        if k.lower() == "user-agent":
            has_ua = True
        r.add_header(k, v)
    if not has_ua:
        r.add_header("User-Agent", f"noisediff/{__version__} (authorized testing)")
    t0 = time.time()
    try:
        with opener.open(r, timeout=timeout) as resp:
            return Resp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(max_bytes), "", time.time() - t0)
    except urllib.error.HTTPError as e:
        body = e.read(max_bytes) if hasattr(e, "read") else b""
        return Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body, "", time.time() - t0)
    except Exception as e:  # network errors, timeouts, TLS errors
        return Resp(0, {}, b"", f"{type(e).__name__}: {e}", time.time() - t0)
