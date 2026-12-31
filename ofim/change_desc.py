from __future__ import annotations

from .colour_design_system import plain
from typing import Any, Dict, List

from .hashing_engine import decode_capabilities, perm_string
from .rule_engine import _mode
from .walker import fmt_ts, human_bytes

# ═══════════════════════════════════════════════════════════════
# CHANGE DESCRIPTION HELPERS
# ═══════════════════════════════════════════════════════════════


def _short_hash(h: Any, n: int = 12) -> str:
    return (str(h)[:n] + "…") if h else "-"

def describe_change(c: Dict[str, Any]) -> List[str]:
    """Human-readable 'field: old → new' lines for a change."""
    lines: List[str] = []
    o, n = c.get("old") or {}, c.get("new") or {}
    k = c["kind"]
    if k == "added":
        lines.append(f"new {n.get('type')} {n.get('perm')} {n.get('owner')}:{n.get('group')} "
                     f"{human_bytes(n.get('size', 0))}")
        if n.get("hash"):
            lines.append(f"hash {_short_hash(n.get('hash'), 24)}")
        if n.get("target"):
            lines.append(f"→ {n.get('target')}")
    elif k == "removed":
        lines.append(f"was {o.get('type')} {o.get('perm')} {o.get('owner')}:{o.get('group')} "
                     f"{human_bytes(o.get('size', 0))}")
    if c.get("moved_from"):
        lines.append(f"same content was at {c['moved_from']}")
    if c.get("moved_to"):
        lines.append(f"same content is now at {c['moved_to']}")
    if "unreadable" in c["kinds"]:
        lines.append("content could not be compared: " + str(n.get("error") or o.get("error") or "no hash in the baseline"))
    for f, (a, b) in (c.get("diff") or {}).items():
        if f in ("uid", "gid"):
            continue
        if f == "hash":
            lines.append(f"hash  {_short_hash(a, 16)} → {_short_hash(b, 16)}")
        elif f == "size":
            try:
                delta = int(b or 0) - int(a or 0)
                lines.append(f"size  {human_bytes(a or 0)} → {human_bytes(b or 0)} ({delta:+,} B)")
            except (TypeError, ValueError):
                lines.append(f"size  {a} → {b}")
        elif f == "perm":
            lines.append(f"mode  {a} → {b}  ({perm_string(_mode(o))} → {perm_string(_mode(n))})")
        elif f in ("mtime", "ctime"):
            lines.append(f"{f} {fmt_ts(a)} → {fmt_ts(b)}")
        elif f == "caps":
            lines.append(f"caps  {', '.join(decode_capabilities(a)) or '-'} → "
                         f"{', '.join(decode_capabilities(b)) or '-'}")
        elif f == "error":
            lines.append(f"read error: {b}")
        else:
            lines.append(f"{f:<5} {a} → {b}")
    return [plain(x) for x in lines]

def change_summary_line(c: Dict[str, Any]) -> str:
    kinds = ",".join(c["kinds"])
    rules = ",".join(h["id"] for h in c.get("rules", []))
    return f"[{c['severity'].upper()}] {c['kind'].upper():<11} {plain(c['path'])}  ({kinds}{'; ' + rules if rules else ''})"
