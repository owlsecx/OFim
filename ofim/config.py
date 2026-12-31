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
    "track_ctime":     False,
    "history_keep":    500,
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
    "default_baseline": "default",
}

CONFIG_PROBLEMS: List[str] = []

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    cfg["paths"] = list(_DEFAULT_PATHS)
    cfg["excludes"] = list(_DEFAULT_EXCLUDES)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                if k == "ignore_atime":         # of version 1, had no effect
                    continue
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif (type(v) is not type(cfg[k]) or type(v) is int and v < 0 or isinstance(v, list) and not all(isinstance(x, str) for x in v)
                      or k == "hash_algo" and v not in HASH_ALGOS
                      or k in ("severity_floor", "fail_on") and v not in ("critical", "high", "medium", "low", "info", "never")):
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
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
