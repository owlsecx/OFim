from __future__ import annotations

from .colour_design_system import plain
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple
import fnmatch
import os
import stat
import sys
import time

from .colour_design_system import C, color, no_color, terminal_width
from .config import CONFIG, _APP_DIR
from .hashing_engine import collect_entry

# ═══════════════════════════════════════════════════════════════
# DIRECTORY WALKER
# ═══════════════════════════════════════════════════════════════


def norm_path(p: str) -> str:
    try:
        return os.path.abspath(os.path.expanduser(p.strip().strip("'\"")))
    except Exception:
        return p

def is_excluded(path: str, patterns: List[str]) -> bool:
    base = os.path.basename(path)
    for pat in patterns:
        if not pat:
            continue
        if fnmatch.fnmatchcase(path, pat) or fnmatch.fnmatchcase(base, pat):
            return True
        if pat.endswith("/*") and path == pat[:-2]:
            return True
    return False

class ScanStats:
    def __init__(self) -> None:
        self.files = 0
        self.dirs = 0
        self.links = 0
        self.special = 0
        self.bytes = 0
        self.hashed = 0
        self.unhashed = 0
        self.errors = 0
        self.excluded = 0
        self.skipped_fs = 0
        self.started = time.time()
        self.elapsed = 0.0
        self.error_samples: List[Tuple[str, str]] = []
        self.closed_dirs: List[str] = []       # nobody could look into these

    def note_error(self, path: str, msg: str) -> None:
        self.errors += 1
        if len(self.error_samples) < 50:
            self.error_samples.append((path, msg))

    def as_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files, "dirs": self.dirs, "symlinks": self.links,
            "special": self.special, "bytes": self.bytes, "hashed": self.hashed, "not_hashed": self.unhashed,
            "errors": self.errors, "excluded": self.excluded,
            "skipped_other_fs": self.skipped_fs,
            "elapsed_s": round(self.elapsed, 3),
        }

def walk_paths(roots: List[str], excludes: List[str], one_fs: bool = True,
               follow_symlinks: bool = False,
               stats: Optional[ScanStats] = None) -> Iterator[Tuple[str, os.stat_result]]:
    """Yield (path, lstat) for every object under each root. Never raises."""
    stats = stats or ScanStats()
    seen_dirs: set = set()
    own = str(_APP_DIR)                         # changes with every run of this program
    for root in roots:
        root = norm_path(root)
        try:
            rst = os.stat(root) if follow_symlinks else os.lstat(root)
        except FileNotFoundError:
            stats.note_error(root, "root does not exist")
            continue
        except OSError as e:
            stats.note_error(root, e.strerror or str(e))
            continue
        # an explicitly chosen root is always scanned; patterns that would
        # swallow the whole root (e.g. /tmp/* for a root under /tmp) are ignored
        excludes_r = [x for x in excludes
                      if not fnmatch.fnmatchcase(root, x)
                      and not fnmatch.fnmatchcase(root.rstrip("/") + "/\0probe", x)]
        root_dev = rst.st_dev
        yield root, rst
        if not stat.S_ISDIR(rst.st_mode):
            continue
        stack: List[str] = [root]
        while stack:
            d = stack.pop()
            try:
                key = os.stat(d)
                ident = (key.st_dev, key.st_ino)
                if ident in seen_dirs:
                    continue
                seen_dirs.add(ident)
            except OSError:
                pass
            try:
                it = os.scandir(d)
            except PermissionError:
                stats.note_error(d, "permission denied (directory)")
                stats.closed_dirs.append(d)
                continue
            except OSError as e:
                stats.note_error(d, e.strerror or str(e))
                stats.closed_dirs.append(d)
                continue
            children: List[Tuple[str, os.stat_result]] = []
            with it:
                while True:
                    try:
                        de = next(it)
                    except StopIteration:
                        break
                    except OSError as e:
                        stats.note_error(d, e.strerror or str(e))
                        break
                    p = de.path
                    if p == own:
                        continue
                    if is_excluded(p, excludes_r):
                        stats.excluded += 1
                        continue
                    try:
                        st = de.stat(follow_symlinks=False)
                    except OSError as e:
                        stats.note_error(p, e.strerror or str(e))
                        continue
                    children.append((p, st))
            children.sort(key=lambda x: x[0])
            for p, st in children:
                yield p, st
                is_dir = stat.S_ISDIR(st.st_mode)
                if not is_dir and follow_symlinks and stat.S_ISLNK(st.st_mode):
                    try:
                        is_dir = os.path.isdir(p)
                    except OSError:
                        is_dir = False
                if is_dir:
                    if one_fs and st.st_dev != root_dev and not stat.S_ISLNK(st.st_mode):
                        stats.skipped_fs += 1
                        continue
                    stack.append(p)

def scan(roots: List[str], algo: Optional[str] = None, excludes: Optional[List[str]] = None,
         hash_content: Optional[bool] = None, max_mb: Optional[int] = None,
         one_fs: Optional[bool] = None, follow_symlinks: Optional[bool] = None,
         progress: bool = False) -> Tuple[Dict[str, Dict[str, Any]], ScanStats]:
    """Scan roots and return ({path: entry}, stats)."""
    algo = algo or CONFIG["hash_algo"]
    excludes = CONFIG["excludes"] if excludes is None else excludes
    hash_content = CONFIG["hash_content"] if hash_content is None else hash_content
    max_mb = CONFIG["max_file_mb"] if max_mb is None else max_mb
    one_fs = CONFIG["one_filesystem"] if one_fs is None else one_fs
    follow_symlinks = CONFIG["follow_symlinks"] if follow_symlinks is None else follow_symlinks
    max_bytes = int(max_mb) * 1024 * 1024 if max_mb and max_mb > 0 else None
    stats = ScanStats()
    entries: Dict[str, Dict[str, Any]] = {}
    last_draw = 0.0
    live = progress and not no_color() and sys.stdout.isatty()
    for p, st in walk_paths(roots, excludes, one_fs, follow_symlinks, stats):
        if p in entries:
            continue
        ent = collect_entry(p, st, algo, hash_content, max_bytes)
        t = ent.get("type")
        if t == "file":
            stats.files += 1
            stats.bytes += ent.get("size", 0)
            if ent.get("hash"):
                stats.hashed += 1
            elif hash_content:
                stats.unhashed += 1
        elif t == "dir":
            stats.dirs += 1
        elif t == "symlink":
            stats.links += 1
        else:
            stats.special += 1
        if ent.get("error") and not str(ent["error"]).startswith("skipped"):
            stats.note_error(p, ent["error"])
        entries[p] = ent
        if live and time.time() - last_draw > 0.1:
            last_draw = time.time()
            n = len(entries)
            short = plain(p if len(p) < 40 else "…" + p[-39:])
            sys.stdout.write(f"\r  {color('⟳', C.CYAN)} {color(f'{n:>8,}', C.WHITE)} objects  "
                             f"{color(human_bytes(stats.bytes), C.DIM):>12}  {color(short, C.DIM)}"
                             + " " * 4)
            sys.stdout.flush()
    if live:
        sys.stdout.write("\r" + " " * min(terminal_width(), 110) + "\r")
        sys.stdout.flush()
    stats.elapsed = time.time() - stats.started
    return entries, stats

def human_bytes(n: float) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    i = 0
    n = float(n or 0)
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    return f"{n:.0f} {units[i]}" if i == 0 else f"{n:.1f} {units[i]}"

def fmt_ts(ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return "-"

def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def iso_to_local(iso: str) -> str:
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return str(iso)
