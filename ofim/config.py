from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json
import os

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OFim"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"
_REPORT_DIR   = _APP_DIR / "reports"
_HISTORY_FILE = _APP_DIR / "history.jsonl"
_KEY_FILE     = _APP_DIR / "hmac.key"

HASH_ALGOS: Dict[str, str] = {
    "sha256":   "SHA-256 (default, FIPS 180-4)",
    "sha512":   "SHA-512 (stronger, slower on 32-bit)",
    "sha3_256": "SHA3-256 (Keccak)",
    "blake2b":  "BLAKE2b-512 (fast, 64-bit optimised)",
    "blake2s":  "BLAKE2s-256 (fast, small platforms)",
}

_DEFAULT_PATHS: List[str] = [
    "/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
    "/usr/local/bin", "/usr/local/sbin", "/boot",
]

_DEFAULT_EXCLUDES: List[str] = [
    "*/.cache/*", "*.swp", "*.swx", "*~", "*/__pycache__/*", "*.pyc",
    "/etc/mtab", "/etc/adjtime", "/etc/ld.so.cache", "/proc/*", "/sys/*",
    "/dev/*", "/run/*", "/tmp/*", "/var/tmp/*",
]

_DEFAULT_CONFIG: Dict[str, Any] = {
    "hash_algo":       "sha256",
    "paths":           list(_DEFAULT_PATHS),
    "excludes":        list(_DEFAULT_EXCLUDES),
    "max_file_mb":     256,
    "follow_symlinks": False,
    "one_filesystem":  True,
    "hash_content":    True,
    "severity_floor":  "info",
    "fail_on":         "high",
    "ignore_mtime":    False,
    "ignore_atime":    True,
    "track_ctime":     False,
    "history_keep":    500,
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
    "default_baseline": "default",
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    cfg["paths"] = list(_DEFAULT_PATHS)
    cfg["excludes"] = list(_DEFAULT_EXCLUDES)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    if cfg.get("hash_algo") not in HASH_ALGOS:
        cfg["hash_algo"] = "sha256"
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

def ensure_dirs() -> None:
    for d in (_APP_DIR, _BASELINE_DIR, _REPORT_DIR):
        try:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        except OSError:
            pass
