from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import os
import stat

from .hashing_engine import decode_capabilities, perm_string
from .walker import fmt_ts

# ═══════════════════════════════════════════════════════════════
# SUSPICIOUS-CHANGE RULE ENGINE
# ═══════════════════════════════════════════════════════════════


_BIN_DIRS = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
             "/usr/local/sbin", "/usr/libexec", "/usr/games", "/opt/bin"]

def path_dirs() -> List[str]:
    out = list(_BIN_DIRS)
    for d in os.environ.get("PATH", "").split(os.pathsep):
        d = d.strip()
        if d and d.startswith("/") and d not in out:
            out.append(os.path.normpath(d))
    return out

_PATH_DIRS: List[str] = path_dirs()

_CRITICAL_FILES = {
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ld.so.preload",
    "/etc/security/opasswd", "/etc/master.passwd",
}
_SENSITIVE_FILES = {
    "/etc/passwd", "/etc/group", "/etc/ssh/sshd_config", "/etc/pam.conf",
    "/etc/ld.so.conf", "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf",
    "/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/crontab",
    "/etc/rc.local", "/etc/inittab", "/etc/fstab", "/etc/securetty",
    "/etc/login.defs", "/etc/hosts.allow", "/etc/hosts.deny", "/etc/doas.conf",
    "/etc/polkit-1/rules.d", "/etc/modprobe.conf", "/etc/modules",
}
_SHELL_RC = {".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_login",
             ".bash_logout", ".zprofile", ".zlogin", ".cshrc", ".tcshrc"}

_TEMP_LOCATIONS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")

RULES: Dict[str, Tuple[str, str]] = {
    # id: (title, default severity)
    "OFIM-001": ("New or gained SUID bit",                     "critical"),
    "OFIM-002": ("New or gained SGID bit",                     "high"),
    "OFIM-003": ("World-writable file or directory",           "high"),
    "OFIM-004": ("Critical authentication / loader file changed", "critical"),
    "OFIM-005": ("Sensitive system configuration changed",     "high"),
    "OFIM-006": ("SSH authorized_keys changed",                "high"),
    "OFIM-007": ("Scheduled task (cron/at/anacron) changed",   "high"),
    "OFIM-008": ("Systemd / init unit changed",                "high"),
    "OFIM-009": ("Binary in PATH directory changed",           "high"),
    "OFIM-010": ("File under /etc changed",                    "medium"),
    "OFIM-011": ("Hidden executable appeared",                 "medium"),
    "OFIM-012": ("Kernel module changed",                      "high"),
    "OFIM-013": ("Boot loader / kernel image changed",         "high"),
    "OFIM-014": ("Shell start-up file changed",                "medium"),
    "OFIM-015": ("Ownership changed on system object",         "medium"),
    "OFIM-016": ("Symlink now points into a temp location",    "high"),
    "OFIM-017": ("Executable bit gained",                      "medium"),
    "OFIM-018": ("Object type changed",                        "high"),
    "OFIM-019": ("File capabilities added or changed",         "high"),
    "OFIM-020": ("Content changed but mtime unchanged/older (timestomp?)", "high"),
    "OFIM-021": ("Sudoers drop-in changed",                    "critical"),
    "OFIM-022": ("PAM module/config changed",                  "high"),
    "OFIM-023": ("Shared library changed",                     "medium"),
    "OFIM-024": ("Critical system file removed",               "high"),
    "OFIM-025": ("Web root script added",                      "medium"),
    "OFIM-026": ("Inode replaced (file swapped in place)",     "low"),
}

def _under(p: str, d: str) -> bool:
    return p == d or p.startswith(d.rstrip("/") + "/")

def virtual_path(path: str, root_prefix: str = "") -> str:
    """Map a scanned path to the path it represents on the live system
    (used for mounted images and for the self-test demo tree)."""
    if root_prefix:
        rp = root_prefix.rstrip("/")
        if path == rp:
            return "/"
        if path.startswith(rp + "/"):
            return path[len(rp):]
    return path

def _mode(e: Optional[Dict[str, Any]]) -> int:
    try:
        return int((e or {}).get("mode", 0))
    except (TypeError, ValueError):
        return 0

def _is_exec(m: int) -> bool:
    return bool(m & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

def _world_writable(e: Optional[Dict[str, Any]]) -> bool:
    if not e or e.get("type") == "symlink":
        return False
    m = _mode(e)
    if not m & stat.S_IWOTH:
        return False
    if e.get("type") == "dir" and m & stat.S_ISVTX:
        return False  # sticky dirs like /tmp are expected
    return True

def evaluate_rules(ch: Dict[str, Any], root_prefix: str = "") -> List[Dict[str, str]]:
    """Return list of {id, title, severity, why} hits for a change record."""
    hits: List[Dict[str, str]] = []
    old, new = ch.get("old"), ch.get("new")
    kinds = set(ch.get("kinds", []))
    vp = virtual_path(ch["path"], root_prefix)
    base = os.path.basename(vp)
    cur = new or old or {}
    om, nm = _mode(old), _mode(new)
    exists_now = new is not None
    content_change = bool(kinds & {"added", "modified", "type", "symlink"})
    any_change = bool(kinds - {"inode", "metadata"})

    def hit(rid: str, why: str, sev: Optional[str] = None) -> None:
        title, dsev = RULES[rid]
        hits.append({"id": rid, "title": title, "severity": sev or dsev, "why": why})

    if exists_now and new.get("type") == "file":
        if nm & stat.S_ISUID and not (old and om & stat.S_ISUID and old.get("type") == "file"):
            own = new.get("owner", "?")
            hit("OFIM-001", f"SUID set (owner {own}, mode {new.get('perm')})",
                "critical" if new.get("uid") == 0 else "high")
        elif nm & stat.S_ISUID and "modified" in kinds:
            hit("OFIM-001", "existing SUID binary had its content replaced", "critical")
        if nm & stat.S_ISGID and not (old and om & stat.S_ISGID):
            hit("OFIM-002", f"SGID set (group {new.get('group')}, mode {new.get('perm')})")
        if _is_exec(nm) and not (old and _is_exec(om)) and old is not None:
            hit("OFIM-017", f"mode {old.get('perm')} → {new.get('perm')}")
        if new.get("caps") != (old or {}).get("caps") and new.get("caps"):
            caps = ", ".join(decode_capabilities(new.get("caps")))
            hit("OFIM-019", f"capabilities: {caps}")
    if exists_now and _world_writable(new) and not _world_writable(old):
        hit("OFIM-003", f"mode {new.get('perm')} ({perm_string(nm)})",
            "critical" if any(_under(vp, d) for d in _PATH_DIRS + ["/etc"]) else "high")

    if any_change:
        if vp in _CRITICAL_FILES:
            hit("OFIM-004", f"{vp} is security-critical")
        elif vp in _SENSITIVE_FILES or _under(vp, "/etc/ssh") and base.endswith("_config"):
            hit("OFIM-005", f"{vp}")
        if _under(vp, "/etc/sudoers.d"):
            hit("OFIM-021", vp)
        if base in ("authorized_keys", "authorized_keys2") or vp.endswith("/.ssh/rc"):
            hit("OFIM-006", vp)
        if (_under(vp, "/etc/cron.d") or _under(vp, "/etc/cron.daily") or
                _under(vp, "/etc/cron.hourly") or _under(vp, "/etc/cron.weekly") or
                _under(vp, "/etc/cron.monthly") or vp == "/etc/crontab" or
                _under(vp, "/var/spool/cron") or _under(vp, "/etc/anacrontab") or
                _under(vp, "/var/spool/at")):
            hit("OFIM-007", vp)
        if (_under(vp, "/etc/systemd") or _under(vp, "/lib/systemd/system") or
                _under(vp, "/usr/lib/systemd/system") or _under(vp, "/etc/init.d") or
                _under(vp, "/etc/rc.d") or ("/.config/systemd/user" in vp) or
                base.endswith((".service", ".timer", ".socket", ".path"))):
            hit("OFIM-008", vp)
        if any(_under(os.path.dirname(vp), d) for d in _PATH_DIRS) and cur.get("type") in (
                "file", "symlink"):
            hit("OFIM-009", f"{os.path.dirname(vp)} is on PATH")
        if _under(vp, "/etc"):
            hit("OFIM-010", vp)
        if _under(vp, "/lib/modules") or _under(vp, "/usr/lib/modules") or base.endswith(
                (".ko", ".ko.xz", ".ko.zst", ".ko.gz")):
            hit("OFIM-012", vp)
        if _under(vp, "/boot"):
            hit("OFIM-013", vp)
        if base in _SHELL_RC or _under(vp, "/etc/profile.d"):
            hit("OFIM-014", vp)
        if _under(vp, "/etc/pam.d") or "/security/pam_" in vp or base.startswith("pam_") and \
                base.endswith(".so"):
            hit("OFIM-022", vp)
        if (".so" in base and (base.endswith(".so") or ".so." in base) and
                (_under(vp, "/lib") or _under(vp, "/usr/lib") or _under(vp, "/lib64") or
                 _under(vp, "/usr/lib64") or _under(vp, "/usr/local/lib"))):
            hit("OFIM-023", vp)

    if "added" in kinds and base.startswith(".") and cur.get("type") == "file" and _is_exec(nm):
        in_bin = any(_under(vp, d) for d in _PATH_DIRS)
        hit("OFIM-011", f"hidden executable {base}", "high" if in_bin else "medium")
    if "added" in kinds and cur.get("type") == "file" and (
            _under(vp, "/var/www") or _under(vp, "/srv/www") or "/public_html/" in vp) and \
            base.lower().endswith((".php", ".phtml", ".jsp", ".jspx", ".aspx", ".asp", ".cgi", ".pl")):
        hit("OFIM-025", vp)
    if "ownership" in kinds and (_under(vp, "/etc") or any(_under(vp, d) for d in _PATH_DIRS)
                                 or _under(vp, "/boot")):
        hit("OFIM-015", f"{old.get('owner')}:{old.get('group')} → {new.get('owner')}:{new.get('group')}",
            "high" if (old and new and old.get("uid") == 0 and new.get("uid") != 0) else None)
    if exists_now and new.get("type") == "symlink" and kinds & {"symlink", "added"}:
        tgt = str(new.get("target") or "")
        if tgt.startswith(_TEMP_LOCATIONS) or "/tmp/" in tgt or "/dev/shm" in tgt:
            hit("OFIM-016", f"→ {tgt}")
    if "type" in kinds:
        hit("OFIM-018", f"{(old or {}).get('type')} → {(new or {}).get('type')}")
    if "modified" in kinds and old and new and new.get("type") == "file":
        try:
            if float(new.get("mtime", 0)) <= float(old.get("mtime", 0)):
                hit("OFIM-020", f"mtime {fmt_ts(old.get('mtime'))} → {fmt_ts(new.get('mtime'))}")
        except (TypeError, ValueError):
            pass
    if "removed" in kinds and (vp in _CRITICAL_FILES or vp in _SENSITIVE_FILES or
                               (old or {}).get("mode", 0) & stat.S_ISUID == 0 and
                               any(_under(os.path.dirname(vp), d) for d in _BIN_DIRS[:4])):
        hit("OFIM-024", vp)
    if "inode" in kinds and not content_change:
        hit("OFIM-026", f"inode {(old or {}).get('inode')} → {(new or {}).get('inode')}")
    return hits
