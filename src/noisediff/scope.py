"""Scope guard. Requests are only sent to hosts the tester explicitly allows."""
from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised when a request would go to a host that is not allowed."""


def _match(host, pattern):
    host, pattern = host.lower().strip("."), pattern.lower().strip()
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


class Scope:
    def __init__(self, allowed):
        self.allowed = [a.strip() for a in allowed if a and a.strip()]
        if not self.allowed:
            raise ScopeError(
                "No allowed hosts given. Use --allow host (for example --allow lab.example.test). "
                "NoiseDiff never sends a request without an explicit scope."
            )

    def check(self, url):
        host = urlsplit(url).hostname
        if not host:
            raise ScopeError(f"Cannot read a host from URL: {url!r}")
        if not any(_match(host, p) for p in self.allowed):
            raise ScopeError(
                f"Blocked: {host} is not in the allowed list ({', '.join(self.allowed)}). No request was sent."
            )
        return host

    def allows(self, url):
        """True if the URL's host is allowed. Does not raise."""
        host = urlsplit(url).hostname
        return bool(host) and any(_match(host, p) for p in self.allowed)
