from __future__ import annotations

from .colour_design_system import plain
from typing import Any, Dict, List, Optional
import fnmatch
import os
import re
import stat

from .colour_design_system import C, color
from .config import HASH_ALGOS
from .hashing_engine import _CHUNK, _open_readonly, decode_capabilities, new_hasher, perm_string
from .rule_engine import _mode
from .walker import fmt_ts, human_bytes

# ═══════════════════════════════════════════════════════════════
# SINGLE-FILE TOOLS
# ═══════════════════════════════════════════════════════════════


def multi_hash(path: str) -> Dict[str, Optional[str]]:
    """Hash one file with every supported algorithm in a single pass."""
    hs = {a: new_hasher(a) for a in HASH_ALGOS}
    try:
        fd = _open_readonly(path)
    except OSError as e:
        return {"error": e.strerror or str(e)}
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return {"error": "not a regular file"}
            while True:
                b = f.read(_CHUNK)
                if not b:
                    break
                for h in hs.values():
                    h.update(b)
    except OSError as e:
        return {"error": e.strerror or str(e)}
    return {a: h.hexdigest() for a, h in hs.items()}

def guess_algo(hexdigest: str) -> List[str]:
    n = len(hexdigest.strip())
    return {64: ["sha256", "sha3_256", "blake2s"], 128: ["sha512", "blake2b"]}.get(n, [])

def lookup_in_baseline(doc: Dict[str, Any], query: str) -> List[Dict[str, Any]]:
    """Find entries by exact path, glob, substring or hash prefix."""
    q = query.strip()
    out = []
    ents = doc.get("entries", {})
    if q in ents:
        return [ents[q]]
    is_hex = bool(re.fullmatch(r"[0-9a-fA-F]{8,128}", q))
    for p, e in ents.items():
        if is_hex and str(e.get("hash", "")).startswith(q.lower()):
            out.append(e)
        elif any(ch in q for ch in "*?[") and fnmatch.fnmatch(p, q):
            out.append(e)
        elif not is_hex and q in p:
            out.append(e)
    return out

def render_entry(e: Dict[str, Any]) -> None:
    print(f"  │ {color(plain(e.get('path', '?')), C.WHITE + C.BOLD)}")
    print(f"  │   type {e.get('type')}  mode {e.get('perm')} ({perm_string(_mode(e))})  "
          f"{e.get('owner')}:{e.get('group')} ({e.get('uid')}:{e.get('gid')})")
    print(f"  │   size {human_bytes(e.get('size', 0))}  inode {e.get('inode')}  nlink {e.get('nlink')}  "
          f"mtime {fmt_ts(e.get('mtime'))}")
    if e.get("hash"):
        print(f"  │   hash {color(e['hash'], C.CYAN)}")
    if e.get("target") is not None and e.get("type") == "symlink":
        print(f"  │   → {plain(e.get('target'))}")
    if e.get("caps"):
        print(f"  │   caps {', '.join(decode_capabilities(e['caps']))}")
    if e.get("error"):
        print(f"  │   {color('error: ' + str(e['error']), C.ORANGE)}")
