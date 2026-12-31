from __future__ import annotations

from .config import HASH_ALGOS
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import hmac
import json
import os
import re

from .identity_constants import __version__
from .colour_design_system import C, color
from .config import CONFIG, _BASELINE_DIR
from .hmac_key import key_id, load_key
from .owner_group import uid_name
from .ui_primitives import err
from .walker import iso_now, norm_path, scan

# ═══════════════════════════════════════════════════════════════
# BASELINE STORAGE + SIGNATURE
# ═══════════════════════════════════════════════════════════════


BASELINE_FORMAT = "OFim-baseline"
BASELINE_SCHEMA = 1

def _canonical(doc: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8", "surrogatepass")

def sign_doc(doc: Dict[str, Any], key: Optional[bytes]) -> Dict[str, Any]:
    if not key:
        doc["signature"] = {"alg": "none", "key_id": "none", "mac": ""}
        return doc
    mac = hmac.new(key, _canonical(doc), hashlib.sha256).hexdigest()
    doc["signature"] = {"alg": "HMAC-SHA256", "key_id": key_id(key), "mac": mac,
                        "signed": iso_now()}
    return doc

def verify_doc(doc: Dict[str, Any], key: Optional[bytes]) -> Tuple[str, str]:
    """Return (status, message). status ∈ valid|tampered|unsigned|wrong_key|nokey."""
    sig = doc.get("signature") or {}
    if not isinstance(sig, dict) or sig.get("alg") in (None, "none") or not sig.get("mac"):
        return "unsigned", "the HMAC signature is missing — OFim always writes one, so it was taken out"
    if not key:
        return "nokey", "no HMAC key available to verify the signature"
    if sig.get("key_id") != key_id(key):
        return "wrong_key", (f"signed with key {sig.get('key_id')} but current key is "
                             f"{key_id(key)}")
    expect = hmac.new(key, _canonical(doc), hashlib.sha256).hexdigest()
    if hmac.compare_digest(expect, str(sig.get("mac", ""))):
        return "valid", f"HMAC-SHA256 verified (key {key_id(key)})"
    return "tampered", "HMAC mismatch — baseline content was altered after signing"

# what a check against such a baseline cannot be relied on for
UNTRUSTED = ("tampered", "wrong_key", "unsigned", "nokey")

_SIG_COLOR = {"valid": C.GREEN, "tampered": C.RED + C.BOLD, "unsigned": C.ORANGE,
              "wrong_key": C.RED, "nokey": C.ORANGE}

def sig_badge(status: str) -> str:
    return color(f"[{status.upper()}]", _SIG_COLOR.get(status, C.WHITE))

def safe_name(name: str) -> str:
    n = re.sub(r"[^A-Za-z0-9._-]", "_", (name or "default").strip())[:64]
    return n or "default"

def baseline_path(name_or_path: str) -> Path:
    """Resolve a baseline name (stored in ~/OFim/baselines) or explicit path."""
    s = (name_or_path or CONFIG.get("default_baseline", "default")).strip()
    if os.sep in s or s.endswith(".json") or s.startswith("~") or s.startswith("."):
        return Path(s).expanduser()
    return _BASELINE_DIR / f"{safe_name(s)}.json"

def build_baseline(name: str, roots: List[str], algo: Optional[str] = None,
                   progress: bool = False, note: str = "",
                   excludes: Optional[List[str]] = None,
                   root_prefix: str = "") -> Dict[str, Any]:
    algo = algo or CONFIG["hash_algo"]
    roots = [norm_path(r) for r in roots]
    excludes = list(CONFIG["excludes"]) if excludes is None else list(excludes)
    entries, stats = scan(roots, algo=algo, excludes=excludes, progress=progress)
    try:
        host = os.uname().nodename
    except AttributeError:
        host = "unknown"
    doc: Dict[str, Any] = {
        "format": BASELINE_FORMAT,
        "schema": BASELINE_SCHEMA,
        "tool": f"OFim {__version__}",
        "name": safe_name(name),
        "created": iso_now(),
        "host": host,
        "user": uid_name(os.getuid()) if hasattr(os, "getuid") else "?",
        "euid": os.geteuid() if hasattr(os, "geteuid") else -1,
        "algo": algo,
        "roots": roots,
        "excludes": excludes,
        "root_prefix": norm_path(root_prefix) if root_prefix else "",
        "options": {
            "max_file_mb": CONFIG["max_file_mb"],
            "one_filesystem": CONFIG["one_filesystem"],
            "follow_symlinks": CONFIG["follow_symlinks"],
            "hash_content": CONFIG["hash_content"],
        },
        "note": note,
        "stats": stats.as_dict(),
        "errors": [{"path": p, "error": m} for p, m in stats.error_samples],
        "entries": entries,
    }
    return doc

def write_baseline(doc: Dict[str, Any], path: Path, key: Optional[bytes] = None) -> bool:
    if key is None:
        key = load_key(create=True)
    sign_doc(doc, key)
    tmp = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1, sort_keys=True)    # names that are no UTF-8 survive as \\udcXX
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return True
    except OSError as e:
        err(f"Cannot write baseline {path}: {e}")
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return False

class BaselineError(Exception):
    pass

def read_baseline(path: Path) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        raise BaselineError(f"baseline not found: {path}")
    except PermissionError:
        raise BaselineError(f"permission denied reading {path}")
    except (OSError, ValueError, RecursionError) as e:
        raise BaselineError(f"cannot parse baseline {path}: {e}")
    if not isinstance(doc, dict) or doc.get("format") != BASELINE_FORMAT:
        raise BaselineError(f"{path} is not an OFim baseline")
    if not isinstance(doc.get("entries"), dict):
        raise BaselineError(f"{path} has no entries table (corrupted?)")
    if not all(isinstance(e, dict) for e in doc["entries"].values()) or not isinstance(doc.get("roots"), list) or doc.get("algo") not in HASH_ALGOS:
        raise BaselineError(f"{path} is damaged")
    return doc

def list_baselines() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        files = sorted(_BASELINE_DIR.glob("*.json"))
    except OSError:
        return out
    key = load_key(create=False)
    for p in files:
        rec: Dict[str, Any] = {"path": str(p), "name": p.stem}
        try:
            doc = read_baseline(p)
            status, _ = verify_doc(doc, key)
            rec.update(created=doc.get("created", "?"), algo=doc.get("algo", "?"),
                       objects=len(doc.get("entries", {})), roots=doc.get("roots", []),
                       status=status, size=p.stat().st_size)
        except BaselineError as e:
            rec.update(created="?", algo="?", objects=0, roots=[], status="corrupt",
                       error=str(e), size=0)
        except OSError:
            rec.update(created="?", algo="?", objects=0, roots=[], status="corrupt", size=0)
        out.append(rec)
    return out
