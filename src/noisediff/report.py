"""Terminal, JSON and HTML reports."""
import html
import json
import time

from . import __version__
from .brand import BRAND_CSS_VARS, FOOTER_HTML, font_css, logo_img

COLORS = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "grey": "90", "bold": "1"}
VERDICT_COLOR = {"LIKELY_BOLA": "red", "REVIEW": "yellow", "BLOCKED": "green", "DIFFERENT": "green",
                 "PUBLIC": "blue", "INVALID": "yellow", "ERROR": "red"}


def _c(text, color, on):
    return f"\033[{COLORS[color]}m{text}\033[0m" if on else str(text)


def render_terminal(results, budget_used=0, color=True):
    out = []
    for r in results:
        out.append("")
        out.append(_c(r["endpoint"], "bold", color) + _c(f"   {r['url']}", "grey", color))
        out.append("─" * 78)
        out.append(f" status            owner {r['owner_status']}   other {r['other_status']}"
                   + (f"   anonymous {r['anon_status']}" if r.get("anon_status") is not None else ""))
        if r["verdict"] in ("ERROR",):
            out.append(f" {_c(r['verdict_text'], 'red', color)}: {r.get('reason', '')}")
            continue
        out.append(f" raw diff          {r['raw_changed']} fields differ " + _c(f"({r['noise_hidden']} are noise, hidden)", "grey", color))
        out.append(f" meaningful diff   {len(r['meaningful'])} fields differ, {round(r['overlap'] * 100)}% of compared fields match")
        if r["noise"]:
            out.append(_c(f" noise ignored     {len(r['noise'])} fields: " + ", ".join(n["path"] for n in r["noise"][:6])
                          + (" ..." if len(r["noise"]) > 6 else ""), "grey", color))
        out.append("")
        out.append(_c(f" VERDICT: {r['verdict_text']}", VERDICT_COLOR.get(r["verdict"], "bold"), color))
        out.append(f" {r['reason']}")
        if r["verdict"] in ("LIKELY_BOLA", "REVIEW", "PUBLIC") and r["matched"]:
            out.append(" Fields that matched the owner's response:")
            for m in r["matched"][:8]:
                flag = _c(" (sensitive)", "red", color) if m["sensitive"] else ""
                out.append(f"   {m['path']}  {_c(m['value'], 'blue', color)}{flag}")
            if r.get("matched_total", 0) > 8:
                out.append(_c(f"   ... and {r['matched_total'] - 8} more in the JSON/HTML report", "grey", color))
        if r["verdict"] == "REVIEW" and r["meaningful"]:
            out.append(" Fields that differ:")
            for m in r["meaningful"][:5]:
                out.append(f"   {m['path']}  owner={m['owner']}  other={m['other']}")
    out.append("")
    out.append("SUMMARY  " + f"{len(results)} endpoint(s) checked, {budget_used} request(s) sent")
    out.append(f" {'endpoint':<34}{'other vs owner':<16}{'noise':<8}verdict")
    for r in results:
        out.append(f" {r['endpoint'][:32]:<34}{str(r['other_status']) + ' / ' + str(r['owner_status']):<16}{len(r['noise']):<8}"
                   + _c(r["verdict_text"], VERDICT_COLOR.get(r["verdict"], "bold"), color))
    out.append("")
    out.append(_c(" NoiseDiff only suggests. Confirm every result by hand before you report it.", "grey", color))
    return "\n".join(out)


def to_json(results, meta):
    return json.dumps({"tool": "noisediff", "version": __version__, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "meta": meta, "results": results}, indent=2)


_CSS = BRAND_CSS_VARS + """
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--f-body);padding:32px 20px}
main{max-width:980px;margin:0 auto}.brand{display:flex;align-items:center;gap:14px;margin:0 0 4px}.brand img{display:block}
h1{font:700 26px var(--f-head);margin:0;letter-spacing:-.01em}h1 em{color:var(--neon);font-style:normal}
.sub{color:var(--mut);margin-bottom:22px}.card{border:1px solid var(--line);border-left:4px solid var(--neon);background:var(--card);padding:16px 18px;margin:0 0 18px}
.top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline}.ep{font:500 15px var(--f-mono)}
.pill{font:400 12px var(--f-mono);padding:3px 10px;border:1px solid currentColor;letter-spacing:.03em}
.LIKELY_BOLA,.ERROR{color:var(--red)}.REVIEW,.INVALID{color:var(--yel)}.BLOCKED,.DIFFERENT{color:var(--grn)}.PUBLIC{color:var(--blu)}
table{border-collapse:collapse;width:100%;margin:8px 0 12px;font-size:13.5px}th,td{border-bottom:1px solid var(--line);text-align:left;padding:6px 8px;vertical-align:top}
th{color:var(--mut);font-weight:600}code,td.m{font-family:var(--f-mono);font-size:12.5px;word-break:break-all}.mut{color:var(--mut)}
.note{border:1px solid var(--line);padding:10px 14px;color:var(--mut);margin-top:24px;font-size:13px}.note b{color:var(--neon);font-weight:600}.flag{color:var(--red)}
h3{font:600 12px var(--f-head);text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:14px 0 4px}"""



def render_html(results, meta, title="NoiseDiff report"):
    e = html.escape
    rows = []
    for r in results:
        sec = [f"<div class='card'><div class='top'><span class='ep'>{e(r['endpoint'])}</span>"
               f"<span class='pill {e(r['verdict'])}'>{e(r['verdict_text'])}</span></div>"
               f"<div class='mut'>{e(r['url'])}</div>"
               f"<p>{e(r.get('reason', ''))}</p>"
               f"<table><tr><th>Owner</th><th>Other user</th><th>Anonymous</th><th>Raw differences</th><th>Noise hidden</th><th>Match</th></tr>"
               f"<tr><td>{r['owner_status']}</td><td>{r['other_status']}</td><td>{'-' if r.get('anon_status') is None else r['anon_status']}</td>"
               f"<td>{r['raw_changed']}</td><td>{r['noise_hidden']}</td><td>{round(r['overlap'] * 100)}%</td></tr></table>"]
        if r["matched"]:
            sec.append("<h3>Fields that matched the owner's response</h3><table><tr><th>Field</th><th>Value</th></tr>")
            for m in r["matched"]:
                sec.append(f"<tr><td class='m'>{e(m['path'])}{' <span class=flag>sensitive</span>' if m['sensitive'] else ''}</td><td class='m'>{e(m['value'])}</td></tr>")
            sec.append("</table>")
        if r["meaningful"]:
            sec.append("<h3>Fields that differ</h3><table><tr><th>Field</th><th>Owner</th><th>Other user</th></tr>")
            for m in r["meaningful"]:
                sec.append(f"<tr><td class='m'>{e(m['path'])}</td><td class='m'>{e(m['owner'])}</td><td class='m'>{e(m['other'])}</td></tr>")
            sec.append("</table>")
        if r["noise"]:
            sec.append(f"<h3>Noise ignored ({len(r['noise'])})</h3><table><tr><th>Field</th><th>Why</th></tr>")
            for n in r["noise"]:
                sec.append(f"<tr><td class='m'>{e(n['path'])}</td><td class='mut'>{e(n['reason'])}</td></tr>")
            sec.append("</table>")
        sec.append("</div>")
        rows.append("".join(sec))
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{e(title)}</title><style>{font_css()}{_CSS}</style></head><body><main>"
            f"<div class='brand'>{logo_img()}<h1>Noise<em>Diff</em> report</h1></div><div class='sub'>{e(meta.get('created', ''))} | {len(results)} endpoint(s) | "
            f"{e(str(meta.get('requests_sent', '')))} requests | scope: {e(', '.join(meta.get('allowed', [])))}</div>"
            + "".join(rows) +
            "<div class='note'>Values are masked unless 'Show real values' was ticked. " + FOOTER_HTML + "</div></main></body></html>")


# ---- retest reports ----
def render_retest_terminal(rt, color=True):
    from .retest import STATUS_COLOR, STATUS_TEXT
    out = ["", _c("RETEST", "bold", color) + _c(f"   compared with the run from {rt.get('previous_created') or 'an earlier run'}", "grey", color),
           "─" * 78]
    for r in rt["rows"]:
        out.append(f" {_c(STATUS_TEXT[r['status']], STATUS_COLOR[r['status']], color)}   {r['endpoint']}")
        out.append(f"   {r['detail']}")
    out.append("")
    out.append("SUMMARY  " + ", ".join(f"{n} {STATUS_TEXT[s].lower()}" for s, n in rt["counts"].items()))
    out.append(_c(" NoiseDiff only suggests. Confirm every result by hand before you report it.", "grey", color))
    return "\n".join(out)


_RT_CSS = ".FIXED,.STILL_SAFE{color:var(--grn)}.STILL_VULNERABLE,.REGRESSED,.ERROR{color:var(--red)}.CHANGED,.NOT_RETESTED{color:var(--yel)}.NEW{color:var(--blu)}" \
          ".sum{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 18px}.sum span{border:1px solid var(--line);padding:6px 12px;font:600 13px ui-monospace,Consolas,monospace}"


def render_retest_html(rt, results, meta):
    from .retest import STATUS_TEXT
    e = html.escape
    pct = lambda v: "-" if v is None else f"{round(v * 100)}%"
    chips = "".join(f"<span class='{s}'>{n} {e(STATUS_TEXT[s])}</span>" for s, n in rt["counts"].items())
    cards = []
    for r in rt["rows"]:
        cards.append(
            f"<div class='card'><div class='top'><span class='ep'>{e(r['endpoint'])}</span>"
            f"<span class='pill {r['status']}'>{e(STATUS_TEXT[r['status']])}</span></div>"
            f"<div class='mut'>{e(r['url'])}</div><p>{e(r['detail'])}</p>"
            f"<table><tr><th></th><th>Verdict</th><th>Field match</th><th>Owner / other status</th></tr>"
            f"<tr><td>Before</td><td class='m'>{e(r['before'] or '-')}</td><td>{pct(r['before_overlap'])}</td>"
            f"<td>{e(' / '.join(map(str, r.get('before_status') or ['-'])))}</td></tr>"
            f"<tr><td>After</td><td class='m'>{e(r['after'] or '-')}</td><td>{pct(r['after_overlap'])}</td>"
            f"<td>{e(' / '.join(map(str, r.get('after_status') or ['-'])))}</td></tr></table></div>")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>NoiseDiff retest report</title><style>{font_css()}{_CSS}{_RT_CSS}</style></head><body><main>"
            f"<div class='brand'>{logo_img()}<h1>Noise<em>Diff</em> retest report</h1></div><div class='sub'>{e(meta.get('created', ''))} | compared with run from "
            f"{e(str(rt.get('previous_created') or 'earlier'))} | {e(str(meta.get('requests_sent', '')))} requests | scope: {e(', '.join(meta.get('allowed', [])))}</div>"
            f"<div class='sum'>{chips}</div>" + "".join(cards) +
            "<div class='note'>A retest shows whether the other user can still read the owner's data. It does not prove the fix is complete: "
            "confirm by hand and try variations. Values are masked unless 'Show real values' was ticked.<br>" + FOOTER_HTML + "</div></main></body></html>")
