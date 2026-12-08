"""Retest mode: compare a new run with a previous results.json and say what was fixed."""
VULN = {"LIKELY_BOLA", "REVIEW"}
SAFE = {"BLOCKED", "DIFFERENT", "PUBLIC"}

FIXED, STILL, REGRESSED, SAFE_OK, CHANGED, ERROR, NEW, MISSING = (
    "FIXED", "STILL_VULNERABLE", "REGRESSED", "STILL_SAFE", "CHANGED", "ERROR", "NEW", "NOT_RETESTED")

STATUS_TEXT = {
    FIXED: "FIXED", STILL: "STILL VULNERABLE", REGRESSED: "REGRESSED (new issue)", SAFE_OK: "Still safe",
    CHANGED: "CHANGED, review by hand", ERROR: "ERROR, could not retest", NEW: "NEW endpoint (no earlier result)",
    MISSING: "NOT RETESTED (was in the earlier run)",
}
STATUS_COLOR = {FIXED: "green", STILL: "red", REGRESSED: "red", SAFE_OK: "green", CHANGED: "yellow", ERROR: "red",
                NEW: "blue", MISSING: "yellow"}


def _key(r):
    return f"{r.get('method', '')} {r.get('url', '')}|{r.get('endpoint', '')}"


def status_for(prev, now):
    pv, nv = prev["verdict"], now["verdict"]
    if nv in ("ERROR", "INVALID"):
        return ERROR, f"Now: {now['verdict_text']}. {now.get('reason', '')}".strip()
    if pv in ("ERROR", "INVALID"):
        return CHANGED, "The earlier test was not valid, so there is nothing to compare against."
    if pv in VULN and nv in SAFE:
        return FIXED, f"Was {prev['verdict_text']}, now {now['verdict_text']}."
    if pv in VULN and nv in VULN:
        if pv == "LIKELY_BOLA" and nv == "REVIEW":
            return STILL, f"Improved but not fixed: {round(now['overlap'] * 100)}% of fields still match (was {round(prev['overlap'] * 100)}%)."
        return STILL, f"Still {now['verdict_text']}."
    if pv in SAFE and nv in VULN:
        return REGRESSED, f"Was {prev['verdict_text']}, now {now['verdict_text']}."
    if pv == nv:
        return SAFE_OK, f"Still {now['verdict_text']}."
    return CHANGED, f"Was {prev['verdict_text']}, now {now['verdict_text']}."


def build_retest(previous, current):
    """previous: dict loaded from results.json; current: list of result dicts from a new run."""
    old = {_key(r): r for r in previous.get("results", [])}
    rows, seen = [], set()
    for now in current:
        k = _key(now)
        seen.add(k)
        prev = old.get(k)
        if prev is None:
            rows.append(dict(endpoint=now["endpoint"], url=now["url"], status=NEW, detail=now["verdict_text"],
                             before=None, after=now["verdict"], before_overlap=None, after_overlap=now["overlap"]))
            continue
        st, detail = status_for(prev, now)
        rows.append(dict(endpoint=now["endpoint"], url=now["url"], status=st, detail=detail, before=prev["verdict"],
                         after=now["verdict"], before_overlap=prev.get("overlap"), after_overlap=now["overlap"],
                         before_status=[prev.get("owner_status"), prev.get("other_status")],
                         after_status=[now.get("owner_status"), now.get("other_status")]))
    for k, prev in old.items():
        if k not in seen:
            rows.append(dict(endpoint=prev["endpoint"], url=prev["url"], status=MISSING, detail="Not in this run.",
                             before=prev["verdict"], after=None, before_overlap=prev.get("overlap"), after_overlap=None))
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"previous_created": previous.get("created"), "rows": rows, "counts": counts}


def exit_code(rt):
    c = rt["counts"]
    return 3 if (c.get(STILL) or c.get(REGRESSED)) else 0
