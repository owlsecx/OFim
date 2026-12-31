from __future__ import annotations

from .colour_design_system import plain
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import shutil

from .baseline_storage import BaselineError, baseline_path, read_baseline, sig_badge, verify_doc, write_baseline
from .colour_design_system import C, color
from .config import HASH_ALGOS, _BASELINE_DIR
from .history_journal import history_record
from .hmac_key import load_key
from .ui_primitives import err, hint, section, warn
from .walker import human_bytes, iso_now, iso_to_local

# ═══════════════════════════════════════════════════════════════
# BASELINE OPERATIONS (accept / archive / re-sign / inspect)
# ═══════════════════════════════════════════════════════════════


_ARCHIVE_DIR = _BASELINE_DIR / "archive"

def archive_baseline(path: Path) -> Optional[Path]:
    """Copy the current baseline into baselines/archive/ before it is replaced."""
    if not path.is_file():
        return None
    try:
        _ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        dst, n = _ARCHIVE_DIR / f"{path.stem}.{ts}.json", 1
        while dst.exists():                     # two within one second
            n += 1
            dst = _ARCHIVE_DIR / f"{path.stem}.{ts}-{n}.json"
        shutil.copy2(path, dst)
        os.chmod(dst, 0o600)
        return dst
    except OSError as e:
        warn(f"Could not archive previous baseline: {e}")
        return None

def accept_all(res: Dict[str, Any], key: Optional[bytes] = None,
               note: str = "accepted all changes") -> Optional[Path]:
    """Replace the baseline entries with the current scan (after review)."""
    base = res.get("_base")
    cur = res.get("_current")
    if base is None or cur is None:
        err("Result does not carry scan data — run a check first.")
        return None
    path = Path(res.get("baseline_path", baseline_path(str(base.get("name")))))
    archive_baseline(path)
    base = dict(base)
    base["entries"] = cur
    base["updated"] = iso_now()
    base["note"] = note
    base["stats"] = res.get("scan_stats", base.get("stats"))
    base["accepted_changes"] = int(base.get("accepted_changes", 0)) + len(res.get("changes", []))
    if write_baseline(base, path, key):
        history_record("accept", None, baseline=base.get("name"),
                       total=len(res.get("changes", [])), note=note)
        return path
    return None

def accept_paths(res: Dict[str, Any], paths: List[str], key: Optional[bytes] = None) -> int:
    """Accept only selected paths (others stay as they were in the baseline)."""
    base = res.get("_base")
    cur = res.get("_current")
    if base is None or cur is None:
        return 0
    path = Path(res.get("baseline_path", baseline_path(str(base.get("name")))))
    entries = dict(base.get("entries", {}))
    n = 0
    for p in paths:
        if p in cur:
            entries[p] = cur[p]
            n += 1
        elif p in entries:
            del entries[p]
            n += 1
    if not n:
        return 0
    archive_baseline(path)
    base = dict(base)
    base["entries"] = entries
    base["updated"] = iso_now()
    base["accepted_changes"] = int(base.get("accepted_changes", 0)) + n
    if write_baseline(base, path, key):
        history_record("accept", None, baseline=base.get("name"), total=n,
                       note="accepted selected paths")
        return n
    return 0

def resign_baseline(path: Path, key: Optional[bytes] = None, force: bool = False) -> Tuple[bool, str]:
    """Re-sign a baseline with the current key. Only one that verifies, unless force:
    a new signature would make a forged baseline look right."""
    try:
        doc = read_baseline(path)
    except BaselineError as e:
        return False, str(e)
    key = key or load_key(create=True)
    status, msg = verify_doc(doc, key)
    if status != "valid" and not force:
        return False, f"refusing to sign it: {msg} (look at it first, then use force)"
    if write_baseline(doc, path, key):
        return True, f"re-signed (was {status})"
    return False, "write failed"

def baseline_info(doc: Dict[str, Any]) -> Dict[str, Any]:
    ents = doc.get("entries", {})
    types: Dict[str, int] = {}
    total = 0
    for e in ents.values():
        types[e.get("type", "?")] = types.get(e.get("type", "?"), 0) + 1
        if e.get("type") == "file":
            total += int(e.get("size", 0) or 0)
    return {"objects": len(ents), "types": types, "bytes": total}

def render_baseline_info(doc: Dict[str, Any], path: Path, key: Optional[bytes]) -> None:
    status, msg = verify_doc(doc, key)
    bi = baseline_info(doc)
    section(f"Baseline {doc.get('name')}")
    print(f"  │ File       : {path}")
    print(f"  │ Signature  : {sig_badge(status)} {color(msg, C.DIM)}")
    print(f"  │ Created    : {iso_to_local(doc.get('created', ''))}"
          + (f"   updated {iso_to_local(doc['updated'])}" if doc.get("updated") else ""))
    print(f"  │ Host/User  : {doc.get('host')} / {doc.get('user')} (euid {doc.get('euid')})")
    print(f"  │ Algorithm  : {doc.get('algo')}  — {HASH_ALGOS.get(doc.get('algo', ''), '?')}")
    print(f"  │ Roots      : {plain(', '.join(doc.get('roots', [])))}")
    if doc.get("root_prefix"):
        print(f"  │ Root prefix: {doc['root_prefix']}")
    print(f"  │ Excludes   : {len(doc.get('excludes', []))} pattern(s)")
    print(f"  │ Objects    : {bi['objects']:,}  ({human_bytes(bi['bytes'])} of file data)")
    print("  │ Types      : " + ", ".join(f"{k} {v:,}" for k, v in sorted(bi["types"].items())))
    if doc.get("note"):
        print(f"  │ Note       : {doc['note']}")
    if doc.get("accepted_changes"):
        print(f"  │ Accepted   : {doc['accepted_changes']} change(s) since creation")
    if doc.get("euid", 0) != 0:
        hint("Baseline was not built as root — some system files may be unhashed.")
