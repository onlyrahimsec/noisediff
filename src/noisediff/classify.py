"""Turn a diff into a verdict. NoiseDiff only suggests; a human confirms every finding."""
import re

BLOCKED = "BLOCKED"
LIKELY_BOLA = "LIKELY_BOLA"
PUBLIC = "PUBLIC"
REVIEW = "REVIEW"
DIFFERENT = "DIFFERENT"
INVALID = "INVALID"
ERROR = "ERROR"

VERDICT_TEXT = {
    BLOCKED: "OK, access blocked",
    LIKELY_BOLA: "LIKELY BROKEN ACCESS CONTROL (BOLA)",
    PUBLIC: "Public data, not a finding",
    REVIEW: "REVIEW, partial data overlap",
    DIFFERENT: "OK, different data",
    INVALID: "INVALID TEST, owner could not read the target",
    ERROR: "ERROR, request failed",
}

_SENSITIVE_NAME = re.compile(
    r"(email|e_mail|phone|mobile|msisdn|address|street|city|zip|postal|name|dob|birth|ssn|nid|passport|"
    r"card|iban|account|balance|salary|password|secret|token|apikey|api_key|username|user_id|owner|customer)",
    re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE = re.compile(r"^\+?[\d\-\s().]{7,}$")


def is_sensitive(path, value):
    last = re.split(r"[.\]]", path.rstrip("]"))[-1] if path != "line" else ""
    if _SENSITIVE_NAME.search(last):
        return True
    if isinstance(value, str) and (_EMAIL.match(value) or (_PHONE.match(value) and sum(c.isdigit() for c in value) >= 8)):
        return True
    return False


def mask(value, show=False, limit=60):
    if show or not isinstance(value, str):
        s = str(value)
    elif _EMAIL.match(value):
        u, d = value.split("@", 1)
        s = f"{u[:1]}***@{d}"
    else:
        s = value if len(value) <= 3 else value[:2] + "*" * min(len(value) - 2, 8)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _informative(v):
    return v not in (None, "", [], {})


def classify(owner_status, other_status, diff, anon_diff=None, anon_status=None, graphql_denied=False,
             review_threshold=0.30, bola_threshold=0.95):
    ok = lambda s: 200 <= s < 300
    if owner_status == 0 or other_status == 0:
        return ERROR, "A request failed or timed out."
    if owner_status == 304:
        return INVALID, ("Owner got 304 Not Modified, so no data came back to compare. The request probably carried cache headers "
                         "(If-None-Match). Capture the HAR again with 'Disable cache' ticked in DevTools.")
    if not ok(owner_status):
        return INVALID, f"Owner got status {owner_status}. Check the owner's token and the request."
    if other_status in (301, 302, 303, 307, 308):
        return BLOCKED, f"Other user was redirected ({other_status}), likely to a login page."
    if other_status in (401, 403):
        return BLOCKED, f"Other user got {other_status}."
    if other_status == 404:
        return BLOCKED, "Other user got 404 (object hidden or not found)."
    if not ok(other_status):
        return ERROR, f"Other user got status {other_status}."
    if graphql_denied:
        return BLOCKED, "GraphQL returned errors and no data for the other user."
    informative_same = [(p, v) for p, v in diff.same if _informative(v)]
    if diff.compared == 0 or not informative_same and not diff.changed:
        return DIFFERENT, "Nothing comparable in the responses."
    if anon_status is not None and ok(anon_status) and anon_diff is not None and anon_diff.overlap >= bola_threshold \
            and informative_same:
        return PUBLIC, "An unauthenticated request returned the same data."
    if diff.overlap >= bola_threshold and informative_same:
        return LIKELY_BOLA, "The other user received the same data as the owner."
    if diff.overlap >= review_threshold:
        return REVIEW, f"{round(diff.overlap * 100)}% of compared fields match the owner's response."
    return DIFFERENT, "The other user's response differs from the owner's."


_LINE_SENSITIVE = re.compile(r"(@[\w-]+\.|\d{6,}|name|email|phone|address|customer|account|card|ssn|passport|salary|balance)", re.I)
_EMAIL_IN = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def line_sensitive(line):
    return bool(_LINE_SENSITIVE.search(line))


def mask_line(line, show=False, limit=70):
    """Mask a line of text/HTML. Emails and long digit runs are hidden; sensitive lines keep only their first characters."""
    if show:
        return line if len(line) <= limit else line[: limit - 1] + "…"
    s = _EMAIL_IN.sub(lambda m: m.group(0)[:1] + "***@***", line)
    s = re.sub(r"\d{4,}", lambda m: "*" * len(m.group(0)), s)
    if line_sensitive(line):
        s = s[:12] + "********"
    return s if len(s) <= limit else s[: limit - 1] + "…"
