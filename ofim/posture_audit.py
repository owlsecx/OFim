from __future__ import annotations

from typing import Any, Dict, List
import os
import stat

from .rule_engine import _TEMP_LOCATIONS, _is_exec, _mode, _world_writable, virtual_path

# ═══════════════════════════════════════════════════════════════
# POSTURE AUDIT (risky state inside a snapshot)
# ═══════════════════════════════════════════════════════════════


def posture_audit(entries: Dict[str, Dict[str, Any]], root_prefix: str = "") -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {
        "suid": [], "sgid": [], "world_writable": [], "capabilities": [],
        "orphaned": [], "hidden_exec": [], "temp_symlinks": [], "unreadable": [],
    }
    for p, e in entries.items():
        t = e.get("type")
        m = _mode(e)
        vp = virtual_path(p, root_prefix)
        if t == "file":
            if m & stat.S_ISUID:
                out["suid"].append(e)
            if m & stat.S_ISGID:
                out["sgid"].append(e)
            if e.get("caps"):
                out["capabilities"].append(e)
            if os.path.basename(vp).startswith(".") and _is_exec(m):
                out["hidden_exec"].append(e)
            if e.get("error") and not str(e["error"]).startswith("skipped"):
                out["unreadable"].append(e)
        if _world_writable(e):
            out["world_writable"].append(e)
        if t == "symlink":
            tgt = str(e.get("target") or "")
            if tgt.startswith(_TEMP_LOCATIONS):
                out["temp_symlinks"].append(e)
        if t in ("file", "dir") and (str(e.get("owner", "")).isdigit() or
                                     str(e.get("group", "")).isdigit()):
            out["orphaned"].append(e)
    return out
