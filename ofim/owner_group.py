from __future__ import annotations

from typing import Dict
import grp
import pwd

# ═══════════════════════════════════════════════════════════════
# OWNER / GROUP RESOLUTION (cached)
# ═══════════════════════════════════════════════════════════════


_UID_CACHE: Dict[int, str] = {}
_GID_CACHE: Dict[int, str] = {}

def uid_name(uid: int) -> str:
    if uid not in _UID_CACHE:
        try:
            _UID_CACHE[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _UID_CACHE[uid] = str(uid)
    return _UID_CACHE[uid]

def gid_name(gid: int) -> str:
    if gid not in _GID_CACHE:
        try:
            _GID_CACHE[gid] = grp.getgrgid(gid).gr_name
        except (KeyError, OverflowError):
            _GID_CACHE[gid] = str(gid)
    return _GID_CACHE[gid]
