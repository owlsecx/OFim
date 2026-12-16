from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import hashlib
import os
import stat

from .config import HASH_ALGOS
from .owner_group import gid_name, uid_name

# ═══════════════════════════════════════════════════════════════
# FILE METADATA + HASHING ENGINE
# ═══════════════════════════════════════════════════════════════


_CHUNK = 1024 * 1024

def new_hasher(algo: str) -> Any:
    algo = (algo or "sha256").lower()
    if algo not in HASH_ALGOS:
        raise ValueError(f"unsupported hash algorithm: {algo}")
    return hashlib.new(algo)

def file_type(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "chardev"
    if stat.S_ISBLK(mode):
        return "blockdev"
    return "other"

def perm_octal(mode: int) -> str:
    return format(stat.S_IMODE(mode), "04o")

def perm_string(mode: int) -> str:
    try:
        return stat.filemode(mode)
    except Exception:
        return "??????????"

def _open_readonly(path: str) -> int:
    """Open strictly read-only, never following a final symlink, and try
    O_NOATIME so the monitor does not even disturb access times."""
    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    if noatime:
        try:
            return os.open(path, flags | noatime)
        except PermissionError:
            pass   # O_NOATIME requires ownership/CAP_FOWNER — fall back
        except OSError:
            pass
    return os.open(path, flags)

def hash_file(path: str, algo: str = "sha256",
              max_bytes: Optional[int] = None) -> Tuple[Optional[str], Optional[str]]:
    """Return (hexdigest, error). Never raises."""
    try:
        h = new_hasher(algo)
    except ValueError as e:
        return None, str(e)
    try:
        fd = _open_readonly(path)
    except PermissionError:
        return None, "permission denied"
    except FileNotFoundError:
        return None, "vanished"
    except OSError as e:
        return None, e.strerror or str(e)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if max_bytes is not None and st.st_size > max_bytes:
            return None, f"skipped (>{max_bytes // (1024*1024)} MiB)"
        with os.fdopen(fd, "rb", closefd=True) as f:
            fd = -1
            while True:
                chunk = f.read(_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest(), None
    except OSError as e:
        return None, e.strerror or str(e)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

def hash_bytes(data: bytes, algo: str = "sha256") -> str:
    h = new_hasher(algo)
    h.update(data)
    return h.hexdigest()

def collect_entry(path: str, st: Optional[os.stat_result] = None, algo: str = "sha256",
                  hash_content: bool = True, max_bytes: Optional[int] = None) -> Dict[str, Any]:
    """Build the metadata record for one path (lstat semantics)."""
    e: Dict[str, Any] = {"path": path}
    try:
        if st is None:
            st = os.lstat(path)
    except FileNotFoundError:
        e.update(type="missing", error="vanished")
        return e
    except OSError as ex:
        e.update(type="unknown", error=ex.strerror or str(ex))
        return e
    mode = st.st_mode
    e.update(
        type=file_type(mode),
        size=int(st.st_size),
        mode=int(mode),
        perm=perm_octal(mode),
        uid=int(st.st_uid),
        gid=int(st.st_gid),
        owner=uid_name(st.st_uid),
        group=gid_name(st.st_gid),
        mtime=round(float(st.st_mtime), 6),
        ctime=round(float(st.st_ctime), 6),
        inode=int(st.st_ino),
        nlink=int(st.st_nlink),
        dev=int(st.st_dev),
    )
    if e["type"] == "symlink":
        try:
            e["target"] = os.readlink(path)
        except OSError as ex:
            e["target"] = None
            e["error"] = ex.strerror or str(ex)
    elif e["type"] == "file":
        if hash_content:
            digest, error = hash_file(path, algo, max_bytes)
            e["hash"] = digest
            if error:
                e["error"] = error
        caps = read_capabilities(path)
        if caps:
            e["caps"] = caps
    return e

def read_capabilities(path: str) -> Optional[str]:
    """Return the security.capability xattr as hex (file capabilities), if any."""
    getx = getattr(os, "getxattr", None)
    if getx is None:
        return None
    try:
        raw = getx(path, "security.capability", follow_symlinks=False)
    except OSError:
        return None
    except Exception:
        return None
    return raw.hex() if raw else None

_CAP_NAMES = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
    "setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service",
    "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
    "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
    "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
    "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
]

def decode_capabilities(hexval: Optional[str]) -> List[str]:
    """Decode a vfs_cap_data blob into capability names (permitted set)."""
    if not hexval:
        return []
    try:
        raw = bytes.fromhex(hexval)
    except ValueError:
        return ["<invalid>"]
    if len(raw) < 12:
        return ["<short>"]
    magic = int.from_bytes(raw[0:4], "little")
    eff = bool(magic & 0x1)
    perm = int.from_bytes(raw[4:8], "little")
    if len(raw) >= 20:
        perm |= int.from_bytes(raw[12:16], "little") << 32
    names = [f"cap_{n}" for i, n in enumerate(_CAP_NAMES) if perm & (1 << i)]
    return [n + ("+ep" if eff else "+p") for n in names] or ["<empty>"]
