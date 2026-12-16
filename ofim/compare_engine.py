from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import fnmatch

from .baseline_storage import BaselineError, baseline_path, read_baseline, verify_doc
from .config import CONFIG
from .hmac_key import load_key
from .rule_engine import evaluate_rules
from .severity_model import CHANGE_TYPES, SEVERITIES, max_sev, sev_rank
from .walker import iso_now, scan

# ═══════════════════════════════════════════════════════════════
# COMPARE ENGINE
# ═══════════════════════════════════════════════════════════════


_KIND_PRIORITY = ["type", "added", "removed", "modified", "symlink", "permissions",
                  "ownership", "inode", "metadata", "unreadable"]

_BASE_SEV: Dict[str, str] = {
    "added": "low", "removed": "low", "modified": "low", "type": "medium",
    "symlink": "medium", "permissions": "low", "ownership": "medium",
    "inode": "info", "metadata": "info", "unreadable": "info",
}

def compare_entries(old: Optional[Dict[str, Any]], new: Optional[Dict[str, Any]],
                    opts: Optional[Dict[str, Any]] = None) -> Tuple[List[str], Dict[str, List[Any]]]:
    """Return (kinds, field-diffs) between two entries of the same path."""
    opts = opts or {}
    if old is None and new is None:
        return [], {}
    if old is None:
        return ["added"], {}
    if new is None:
        return ["removed"], {}
    kinds: List[str] = []
    diff: Dict[str, List[Any]] = {}

    def d(field: str) -> bool:
        a, b = old.get(field), new.get(field)
        if a != b:
            diff[field] = [a, b]
            return True
        return False

    if d("type"):
        kinds.append("type")
        return kinds, diff
    t = new.get("type")
    if t == "file":
        oh, nh = old.get("hash"), new.get("hash")
        if oh and nh:
            if oh != nh:
                diff["hash"] = [oh, nh]
                kinds.append("modified")
            d("size")
        elif oh and not nh:
            # current file could not be hashed — fall back to size
            if d("size"):
                kinds.append("modified")
            else:
                kinds.append("unreadable")
                diff["error"] = [old.get("error"), new.get("error")]
        else:
            if d("size"):
                kinds.append("modified")
        if d("caps") and "modified" not in kinds:
            kinds.append("permissions")
    elif t == "symlink":
        if d("target"):
            kinds.append("symlink")
    if d("perm"):
        kinds.append("permissions")
    oo = d("uid")
    og = d("gid")
    if oo or og:
        kinds.append("ownership")
        diff["owner"] = [f"{old.get('owner')}:{old.get('group')}",
                         f"{new.get('owner')}:{new.get('group')}"]
    if d("inode"):
        kinds.append("inode")
    meta = False
    if t != "dir" and not opts.get("ignore_mtime") and d("mtime"):
        meta = True
    if opts.get("track_ctime") and d("ctime"):
        meta = True
    if t == "file" and d("nlink"):
        meta = True
    if meta and not kinds:
        kinds.append("metadata")
    return kinds, diff

def primary_kind(kinds: List[str]) -> str:
    for k in _KIND_PRIORITY:
        if k in kinds:
            return k
    return kinds[0] if kinds else "metadata"

def compare_baseline(base: Dict[str, Any], current: Dict[str, Dict[str, Any]],
                     root_prefix: Optional[str] = None,
                     opts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Diff a baseline doc against a fresh scan. Returns a result document."""
    opts = dict(opts or {})
    opts.setdefault("ignore_mtime", CONFIG.get("ignore_mtime", False))
    opts.setdefault("track_ctime", CONFIG.get("track_ctime", False))
    if root_prefix is None:
        root_prefix = str(base.get("root_prefix", "") or "")
    bent: Dict[str, Dict[str, Any]] = base.get("entries", {})
    changes: List[Dict[str, Any]] = []
    all_paths = sorted(set(bent) | set(current))
    for p in all_paths:
        o, n = bent.get(p), current.get(p)
        kinds, diff = compare_entries(o, n, opts)
        if not kinds:
            continue
        ch: Dict[str, Any] = {"path": p, "kinds": kinds, "kind": primary_kind(kinds),
                              "diff": diff, "old": o, "new": n}
        hits = evaluate_rules(ch, root_prefix)
        sev = max_sev([_BASE_SEV.get(k, "info") for k in kinds] + [h["severity"] for h in hits])
        ch["rules"] = hits
        ch["severity"] = sev
        changes.append(ch)
    changes.sort(key=lambda c: (-sev_rank(c["severity"]), _KIND_PRIORITY.index(c["kind"])
                                if c["kind"] in _KIND_PRIORITY else 99, c["path"]))
    counts = {k: 0 for k in CHANGE_TYPES}
    for c in changes:
        for k in c["kinds"]:
            counts[k] = counts.get(k, 0) + 1
    sevc = {s: sum(1 for c in changes if c["severity"] == s) for s in SEVERITIES}
    return {
        "baseline": base.get("name"),
        "baseline_created": base.get("created"),
        "algo": base.get("algo"),
        "roots": base.get("roots", []),
        "root_prefix": root_prefix,
        "checked": iso_now(),
        "host": base.get("host"),
        "objects_baseline": len(bent),
        "objects_current": len(current),
        "counts": counts,
        "severity_counts": sevc,
        "max_severity": max_sev([c["severity"] for c in changes]) if changes else "none",
        "changes": changes,
    }

def filter_changes(result: Dict[str, Any], floor: str = "info",
                   kinds: Optional[List[str]] = None,
                   pattern: Optional[str] = None) -> List[Dict[str, Any]]:
    fr = sev_rank(floor)
    out = []
    for c in result.get("changes", []):
        if sev_rank(c["severity"]) < fr:
            continue
        if kinds and not set(kinds) & set(c["kinds"]):
            continue
        if pattern and not fnmatch.fnmatch(c["path"], pattern) and pattern not in c["path"]:
            continue
        out.append(c)
    return out

def run_check(base_ref: str, progress: bool = False,
              key: Optional[bytes] = None) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """Load + verify a baseline, rescan its roots and diff.
    Returns (result | None, sig_status, message)."""
    path = baseline_path(base_ref)
    try:
        base = read_baseline(path)
    except BaselineError as e:
        return None, "error", str(e)
    if key is None:
        key = load_key(create=False)
    status, msg = verify_doc(base, key)
    opts = base.get("options", {})
    current, stats = scan(base.get("roots", []), algo=base.get("algo"),
                          excludes=base.get("excludes", CONFIG["excludes"]),
                          hash_content=opts.get("hash_content", True),
                          max_mb=opts.get("max_file_mb", CONFIG["max_file_mb"]),
                          one_fs=opts.get("one_filesystem", True),
                          follow_symlinks=opts.get("follow_symlinks", False),
                          progress=progress)
    res = compare_baseline(base, current)
    res["baseline_path"] = str(path)
    res["signature"] = {"status": status, "message": msg}
    res["scan_stats"] = stats.as_dict()
    res["scan_errors"] = [{"path": p, "error": m} for p, m in stats.error_samples]
    res["_current"] = current
    res["_base"] = base
    if status in ("tampered", "wrong_key"):
        res["max_severity"] = "critical"
    return res, status, msg

def gate_failed(result: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "never":
        return False
    if result.get("signature", {}).get("status") in ("tampered", "wrong_key"):
        return True
    fr = sev_rank(fail_on)
    return any(sev_rank(c["severity"]) >= fr for c in result.get("changes", []))
