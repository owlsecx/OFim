from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple
import hashlib
import os
import secrets
import stat

from .config import _KEY_FILE
from .hashing_engine import perm_octal
from .ui_primitives import err, warn
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# HMAC KEY MANAGEMENT
# ═══════════════════════════════════════════════════════════════


def key_path() -> Path:
    if state._KEY_OVERRIDE:
        return Path(state._KEY_OVERRIDE).expanduser()
    env = os.environ.get("OFIM_KEY_FILE")
    return Path(env).expanduser() if env else _KEY_FILE

def load_key(create: bool = True) -> Optional[bytes]:
    """Load the HMAC key. Precedence: OFIM_HMAC_KEY env → key file.
    A new 256-bit key is generated (mode 0600) when none exists."""
    env = os.environ.get("OFIM_HMAC_KEY")
    if env:
        return env.encode("utf-8")
    kp = key_path()
    try:
        if kp.is_file():
            good, why = key_file_perms_ok()
            if not good:
                warn(f"HMAC key: {why}")
            raw = kp.read_text(encoding="utf-8").strip()
            if not raw:
                err(f"HMAC key {kp} is empty")
                return None
            if raw:
                try:
                    return bytes.fromhex(raw)
                except ValueError:
                    return raw.encode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        err(f"Cannot read HMAC key {kp}: {e}")
        return None
    if not create:
        return None
    try:
        kp.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(str(kp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key.hex() + "\n")
        return key
    except FileExistsError:
        return load_key(create=False)
    except OSError as e:
        err(f"Cannot create HMAC key {kp}: {e}")
        return None

def key_id(key: Optional[bytes]) -> str:
    if not key:
        return "none"
    return hashlib.sha256(b"OFim-key-id:" + key).hexdigest()[:16]

def key_file_perms_ok() -> Tuple[bool, str]:
    kp = key_path()
    if os.environ.get("OFIM_HMAC_KEY"):
        return True, "key supplied via OFIM_HMAC_KEY environment variable"
    try:
        st = os.stat(kp)
    except OSError:
        return False, f"key file not found ({kp})"
    if stat.S_IMODE(st.st_mode) & 0o077:
        return False, f"key file {kp} is accessible by group/other ({perm_octal(st.st_mode)})"
    return True, f"{kp} ({perm_octal(st.st_mode)})"
