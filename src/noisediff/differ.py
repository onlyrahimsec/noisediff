"""Compare two responses, ignoring learned noise."""
from dataclasses import dataclass, field

from .normalize import wildcard


@dataclass
class DiffResult:
    kind: str = "json"
    raw_changed: int = 0
    noise_hidden: int = 0
    same: list = field(default_factory=list)          # [(path, value)]
    changed: list = field(default_factory=list)       # [(path, owner_value, other_value)]
    owner_only: list = field(default_factory=list)    # [(path, value)]
    other_only: list = field(default_factory=list)
    overlap: float = 0.0
    compared: int = 0


def diff_json(owner_flat, other_flat, volatile):
    allp = set(owner_flat) | set(other_flat)
    raw = [p for p in allp if p not in owner_flat or p not in other_flat or owner_flat[p] != other_flat[p]]
    keep = {p for p in allp if wildcard(p) not in volatile}
    r = DiffResult(kind="json", raw_changed=len(raw), compared=len(keep))
    for p in sorted(keep):
        if p in owner_flat and p in other_flat:
            if owner_flat[p] == other_flat[p]:
                r.same.append((p, owner_flat[p]))
            else:
                r.changed.append((p, owner_flat[p], other_flat[p]))
        elif p in owner_flat:
            r.owner_only.append((p, owner_flat[p]))
        else:
            r.other_only.append((p, other_flat[p]))
    meaningful = len(r.changed) + len(r.owner_only) + len(r.other_only)
    r.noise_hidden = max(0, r.raw_changed - meaningful)
    r.overlap = len(r.same) / len(keep) if keep else 0.0
    return r


def diff_text(owner_lines, other_lines, volatile):
    a, b = owner_lines - volatile, other_lines - volatile
    raw = len(owner_lines ^ other_lines)
    r = DiffResult(kind="text", raw_changed=raw, compared=len(a | b))
    r.same = [(f"line", l) for l in sorted(a & b)]
    r.owner_only = [("line", l) for l in sorted(a - b)]
    r.other_only = [("line", l) for l in sorted(b - a)]
    r.noise_hidden = max(0, raw - len(r.owner_only) - len(r.other_only))
    r.overlap = len(a & b) / len(a | b) if (a | b) else 0.0
    return r
